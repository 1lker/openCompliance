import { formatNumber } from "../i18n";
import { evidenceText } from "../evidence/messages";
import { useTranslation } from "react-i18next";
import { FileInput } from "@astryxdesign/core/FileInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { activityKeys } from "../activity/useWorkspaceActivity";
import { auditEngagementKeys } from "../audit-engagements/queries";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { RetentionScopeError } from "../evidence-retention/transport";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { useActionToast } from "../ui/feedback";
import { FormSection } from "../ui/forms/FormSection";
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

const MAX_REASON_CHARS = TEXT_MAX;

const redactionFailureMessages: Record<string, string> = {
  get redaction_unchanged() { return evidenceText("evidence.theRedactedCopyMatchesTheOriginalVersion"); },
  get evidence_tombstoned() { return evidenceText("evidence.thisDocumentVersionWasDeletedUnderRetention"); },
  get unsupported_media_type() { return evidenceText("evidence.textValuesCanBeHiddenOnThe"); },
  get role_not_allowed() { return evidenceText("evidence.yourRoleCannotCreateRedactedDocumentCopies"); },
  get request_id_reused() { return evidenceText("evidence.documentRedactionConflict"); },
  get conflict() { return evidenceText("evidence.thisRequestConflictsWithAnEarlierRequest"); },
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
  versions,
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
  versions?: readonly DocumentVersion[];
  limits: DocumentLimits | null;
  onClose: () => void;
  onCreated: (redaction: RedactionRecord) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const versionNumber = version?.version ?? null;
  const [prevOpen, setPrevOpen] = useState(isOpen);
  const [prevVersionNumber, setPrevVersionNumber] = useState<number | null>(versionNumber);
  const [selectedVersionNumber, setSelectedVersionNumber] = useState<number | null>(versionNumber);
  const [mode, setMode] = useState<RedactionMode>(() => (isTextDocument(version) ? "text" : "file"));
  const [file, setFile] = useState<File | null>(null);
  const [fieldsRaw, setFieldsRaw] = useState("");
  const [termsRaw, setTermsRaw] = useState("");
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const controller = useRef<AbortController | null>(null);

  // Reset form state synchronously when opening so the drawer's first open commit already mounts
  // the matching redaction input (`TextArea` vs `FileInput`) without unmounting a focused control.
  if (isOpen !== prevOpen || (isOpen && versionNumber !== prevVersionNumber)) {
    setPrevOpen(isOpen);
    setPrevVersionNumber(versionNumber);
    if (isOpen) {
      setSelectedVersionNumber(versionNumber);
      setMode(isTextDocument(version) ? "text" : "file");
      setFile(null);
      setFieldsRaw("");
      setTermsRaw("");
      setReason("");
      setSubmitted(false);
      setError(null);
    }
  }

  const availableVersions = versions && versions.length > 0 ? versions : version ? [version] : [];
  const activeVersion = availableVersions.find((item) => item.version === selectedVersionNumber) ?? version;
  const supportsTextRedaction = isTextDocument(activeVersion);

  useEffect(() => () => controller.current?.abort(), []);

  function selectVersion(nextVersion: number) {
    const found = availableVersions.find((item) => item.version === nextVersion) ?? null;
    setSelectedVersionNumber(nextVersion);
    setMode(isTextDocument(found) ? "text" : "file");
    setFile(null);
    setError(null);
  }

  const redactedFields = parseListInput(fieldsRaw);
  const redactTerms = parseListInput(termsRaw);
  const trimmedReason = reason.trim();

  const fileProblem = mode !== "file"
    ? null
    : file === null
      ? t("evidence.chooseARedactedFileCopyToUpload")
      : file.size === 0
        ? t("evidence.thisFileIsEmpty")
        : limits !== null && file.size > limits.maxBytes
          ? t("evidence.thisFileIsTheLimitIs", { value: formatBytes(file.size), second: formatBytes(limits.maxBytes) })
          : limits !== null && !limits.contentTypes.includes(declaredContentType(file))
            ? t("evidence.upload", { value: allowedTypesText(limits) })
            : null;

  const termsProblem = mode !== "text"
    ? null
    : redactTerms.length === 0
      ? t("evidence.enterAtLeastOneLiteralValueTo")
      : null;

  const fieldsProblem = redactedFields.length === 0
    ? t("evidence.nameAtLeastOneRedactedField")
    : null;

  const reasonProblem = !trimmedReason
    ? t("evidence.enterAReasonForCreatingThisRedacted")
    : codePointLength(trimmedReason) > MAX_REASON_CHARS
      ? t("evidence.useUpToCharacters", { value: formatNumber(MAX_REASON_CHARS) })
      : null;

  const missing = fileProblem ?? termsProblem ?? fieldsProblem ?? reasonProblem;

  const { getRequestId, rotateRequestId } = useStableRequestId(JSON.stringify([
    documentId,
    activeVersion?.version ?? null,
    mode,
    file ? [file.name, file.size, file.type, file.lastModified] : null,
    redactedFields,
    mode === "text" ? redactTerms : null,
    trimmedReason,
  ]));

  const isDirty = file !== null || fieldsRaw.trim() !== "" || termsRaw.trim() !== "" || trimmedReason !== "";

  async function submit() {
    setSubmitted(true);
    if (!activeVersion || missing || busy) return;
    if (mode === "file" && !file) return;
    setBusy(true);
    setError(null);
    controller.current?.abort();
    const currentController = new AbortController();
    controller.current = currentController;
    const requestId = getRequestId("doc-redact");
    try {
      const response = mode === "text"
        ? await createDocumentTextRedaction(
            access,
            documentId,
            activeVersion.version,
            { redactedFields, redactTerms, reason: trimmedReason },
            requestId,
            currentController.signal,
          )
        : await createDocumentFileRedaction(
            access,
            documentId,
            activeVersion.version,
            file as File,
            redactedFields,
            trimmedReason,
            requestId,
            currentController.signal,
          );
      if (currentController.signal.aborted) return;
      rotateRequestId();
      await Promise.all([
        queryClient.invalidateQueries({
          queryKey: documentRedactionKeys.version(access, documentId, activeVersion.version),
        }),
        queryClient.invalidateQueries({
          queryKey: auditEngagementKeys.all(access),
        }),
        queryClient.invalidateQueries({
          queryKey: activityKeys.all(access),
        }),
      ]);
      toast.done(evidenceText("evidence.redactedCopyCreated"));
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
      if (mode === "text" && code === "document_type_not_allowed") {
        setError(evidenceText("evidence.textValuesCanBeHiddenOnThe"));
      } else {
        setError((code && (redactionFailureMessages[code] ?? uploadFailureMessages[code])) ?? evidenceText("evidence.theRedactedCopyCouldNotBeCreated"));
      }
    } finally {
      if (!currentController.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen && activeVersion !== null}
      title={t("evidence.createRedactedCopy")}
      subtitle={activeVersion ? t("evidence.documentVersionReference", { documentTitle, version: activeVersion.version }) : undefined}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("evidence.createRedactedCopy")}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={submitted && missing ? missing : undefined}
      error={error ?? undefined}
    >
      <FormSection title={t("evidence.copy")} description={t("evidence.theOriginalStaysUnchanged")}>
      {availableVersions.length > 1 && activeVersion && (
        <Selector
          label={t("evidence.documentVersion")}
          value={String(activeVersion.version)}
          options={availableVersions.map((item) => ({
            value: String(item.version),
            label: t("evidence.versionLabel", { version: item.version, fileName: item.fileName }),
          }))}
          onChange={(next) => {
            if (!next) return;
            const parsed = Number.parseInt(next, 10);
            if (Number.isInteger(parsed)) selectVersion(parsed);
          }}
          isDisabled={busy}
        />
      )}

      {supportsTextRedaction && (
        <RadioList
          label={t("evidence.howToMakeTheCopy")}
          value={mode}
          isDisabled={busy}
          onChange={(next) => setMode(next === "file" ? "file" : "text")}
        >
          <RadioListItem value="text" label={t("evidence.redactTextValuesOnTheServer")} />
          <RadioListItem value="file" label={t("evidence.uploadAPreparedRedactedFile")} />
        </RadioList>
      )}

      {mode === "file" ? (
        <FileInput
          label={t("evidence.redactedFile")}
          value={file}
          onChange={(next) => setFile(Array.isArray(next) ? next[0] ?? null : next)}
          accept={limits ? acceptedFiles(limits) : undefined}
          labelTooltip={limits ? t("evidence.upTo", { value: allowedTypesText(limits), second: formatBytes(limits.maxBytes) }) : undefined}
          status={submitted && fileProblem ? { type: "error", message: fileProblem } : undefined}
          isDisabled={busy}
        />
      ) : (
        <TextArea
          label={t("evidence.valuesToRedact")}
          labelTooltip={t("evidence.enterOneLiteralStringPerLineOr")}
          placeholder={t("evidence.aliceExampleCom")}
          value={termsRaw}
          onChange={setTermsRaw}
          rows={3}
          status={submitted && termsProblem ? { type: "error", message: termsProblem } : undefined}
          isDisabled={busy}
        />
      )}

      </FormSection>
      <FormSection title={t("evidence.details")}>
      <TextInput
        label={t("evidence.redactedFieldsLabel")}
        labelTooltip={t("evidence.theLabelsOfTheFieldsThisCopy")}
        placeholder={t("evidence.emailPhoneNumber")}
        value={fieldsRaw}
        onChange={setFieldsRaw}
        status={submitted && fieldsProblem ? { type: "error", message: fieldsProblem } : undefined}
        isDisabled={busy}
      />

      <TextArea
        label={t("evidence.reason")}
        labelTooltip={t("evidence.recordedInActivityLogAlongsideTheCopy")}
        value={reason}
        onChange={setReason}
        rows={3}
        maxLength={MAX_REASON_CHARS}
        status={submitted && reasonProblem ? { type: "error", message: reasonProblem } : undefined}
        isDisabled={busy}
      />
      </FormSection>
    </FormDrawer>
  );
}
