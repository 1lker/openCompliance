import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { isControlDate } from "../controls/transport";
import { useDocumentPinAction } from "../controls/useDocumentPinAction";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { FileDropzone, fileKey, type DropzoneFileState } from "../ui/forms/FileDropzone";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import {
  canPinDocumentToControl,
  ControlPinFields,
  pinAccessError,
  todayUtcIso,
  usePinControlChoices,
} from "./controlPinning";
import {
  acceptedFiles,
  classificationLabels,
  declaredContentType,
  formatBytes,
  uploadDocument,
  type Classification,
  type DocumentLimits,
} from "./transport";

const typeNames: Record<string, string> = {
  "application/pdf": "PDF",
  "image/png": "PNG",
  "image/jpeg": "JPEG",
  "text/plain": "plain text",
  "text/csv": "CSV",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation": "PowerPoint",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "Word",
  "video/mp4": "MP4 video",
};

const STORAGE_UNAVAILABLE = "document_storage_unavailable";

/** What each upload refusal means, by the server's reason code. */
export const uploadFailureMessages: Record<string, string> = {
  [STORAGE_UNAVAILABLE]: "Document storage is not set up on this server.",
  document_type_not_allowed: "This file type is not accepted.",
  document_too_large: "This file is larger than the upload limit.",
  document_hash_mismatch: "The file changed while uploading. Choose it again.",
  document_empty: "This file is empty.",
  document_access_denied: "Your role cannot upload documents.",
};

export type UploadTarget = { kind: "new" } | { kind: "version"; documentId: string; title: string };

type StoredUpload = { documentId: string; title: string; version: number };

export function allowedTypesText(limits: DocumentLimits): string {
  return limits.contentTypes.map((type) => typeNames[type] ?? type).join(", ");
}

function titleFromFile(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(0, dot) : name;
}

export function DocumentUploadDrawer({ access, limits, target, onClose, onUploaded, onStorageUnavailable, onAccessChange }: {
  access: WorkspaceAccess;
  /** Known once the document list has loaded; the server checks size and type either way. */
  limits: DocumentLimits | null;
  target: UploadTarget | null;
  onClose: (storedDocumentId?: string) => void;
  /** Without a message, the pin to controls already confirmed the upload. */
  onUploaded: (documentId: string, message?: string) => void;
  /** The server has no private storage after all: the page reloads and says so, instead of this form failing. */
  onStorageUnavailable: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [files, setFiles] = useState<File[]>([]);
  const [fileStates, setFileStates] = useState<Record<string, DropzoneFileState>>({});
  const file = files[0] ?? null;
  const [title, setTitle] = useState("");
  const [classification, setClassification] = useState<Classification>("internal");
  const [ownerMemberId, setOwnerMemberId] = useState(access.memberId);
  const [controlsRequested, setControlsRequested] = useState(false);
  const [selectedControlIds, setSelectedControlIds] = useState<string[]>([]);
  const [evidenceOn, setEvidenceOn] = useState<ISODateString | undefined>(undefined);
  const [storedUpload, setStoredUpload] = useState<StoredUpload | null>(null);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const controller = useRef<AbortController | null>(null);
  const isOpen = target !== null;
  const canPin = canPinDocumentToControl(access);

  const controlChoices = usePinControlChoices(access, isOpen && canPin && controlsRequested, onAccessChange);
  const pinAction = useDocumentPinAction({
    access,
    onAccessError: pinAccessError(onAccessChange),
    onPinned: (pin) => onUploaded(pin.documentId),
  });
  const { clear: clearPin } = pinAction;

  useEffect(() => {
    if (!isOpen) return;
    setFiles([]);
    setFileStates({});
    setTitle("");
    setClassification("internal");
    setOwnerMemberId(access.memberId);
    setControlsRequested(false);
    setSelectedControlIds([]);
    setEvidenceOn(undefined);
    setStoredUpload(null);
    setSubmitted(false);
    setError(null);
    clearPin();
  }, [isOpen, access.memberId, clearPin]);

  useEffect(() => () => controller.current?.abort(), []);

  const isBatch = target?.kind === "new" && files.length > 1;
  const problemFor = (candidate: File) => (candidate.size === 0
    ? "This file is empty."
    : limits !== null && candidate.size > limits.maxBytes
      ? `Larger than ${formatBytes(limits.maxBytes)}. Remove it to upload the rest.`
      : limits !== null && !limits.contentTypes.includes(declaredContentType(candidate))
        ? "This file type is not accepted."
        : undefined);
  const fileProblem = storedUpload !== null
    ? null
    : isBatch
      ? (files.some((candidate) => problemFor(candidate)) ? "Remove the files that cannot be uploaded." : null)
      : file === null
      ? "Choose a file to upload."
      : file.size === 0
        ? "This file is empty."
        : limits !== null && file.size > limits.maxBytes
          ? `This file is ${formatBytes(file.size)}; the limit is ${formatBytes(limits.maxBytes)}.`
          : limits !== null && !limits.contentTypes.includes(declaredContentType(file))
            ? `Upload ${allowedTypesText(limits)}.`
            : null;
  const titleProblem = storedUpload === null && target?.kind === "new" && !isBatch && !title.trim() ? "Enter a document title." : null;
  const ownerProblem = storedUpload === null && target?.kind === "new" && !ownerMemberId ? "Choose the owner." : null;
  const dateProblem = selectedControlIds.length > 0 && (!evidenceOn || !isControlDate(evidenceOn))
    ? "Enter the evidence date."
    : null;
  const missing = fileProblem ?? titleProblem ?? ownerProblem ?? dateProblem;
  const { getRequestId, rotateRequestId } = useStableRequestId(JSON.stringify([
    target,
    file && [file.name, file.size, file.type, file.lastModified],
    title.trim(),
    classification,
    ownerMemberId,
  ]));

  function handleSelectControls(ids: string[]) {
    setSelectedControlIds(ids);
    if (ids.length > 0 && !evidenceOn) {
      setEvidenceOn(todayUtcIso());
    }
  }

  /** Several new documents at once: each file is its own document, titled by its file name, uploaded in turn. */
  async function submitBatch() {
    setError(null);
    setBusy(true);
    controller.current?.abort();
    const currentController = new AbortController();
    controller.current = currentController;
    let lastId: string | null = null;
    let stored = 0;
    setFileStates((current) => Object.fromEntries(files.map((candidate) => {
      const key = fileKey(candidate);
      return [key, current[key]?.kind === "done" ? current[key] : { kind: "ready" }];
    })));
    for (const candidate of files) {
      const key = fileKey(candidate);
      if (fileStates[key]?.kind === "done") continue;
      setFileStates((current) => ({ ...current, [key]: { kind: "uploading" } }));
      try {
        const result = await uploadDocument(access, candidate, {
          kind: "new",
          input: { title: titleFromFile(candidate.name), classification, ownerMemberId },
        }, createRequestId("document"), currentController.signal);
        if (currentController.signal.aborted) return;
        lastId = result.document.id;
        stored += 1;
        setFileStates((current) => ({ ...current, [key]: { kind: "done" } }));
      } catch (failure) {
        if (currentController.signal.aborted) return;
        if (failure instanceof ApiError && failure.status === 401) {
          onAccessChange(failure);
          return;
        }
        const reason = failure instanceof ApiError ? failure.reason : undefined;
        if (reason === STORAGE_UNAVAILABLE) {
          onStorageUnavailable();
          return;
        }
        const message = (reason && uploadFailureMessages[reason]) ?? "Could not be uploaded. Try again.";
        setFileStates((current) => ({ ...current, [key]: { kind: "failed", reason: message } }));
      }
    }
    setBusy(false);
    if (lastId !== null && stored === files.length) {
      onUploaded(lastId, `${stored} documents uploaded.`);
    } else if (stored > 0) {
      setError(`${stored} of ${files.length} documents uploaded. Remove or retry the others.`);
    }
  }

  async function submit() {
    setSubmitted(true);
    if (!target || missing || busy || pinAction.busy) return;
    if (isBatch) {
      await submitBatch();
      return;
    }
    if (storedUpload === null && !file) return;
    const pinTargets = selectedControlIds
      .map((id) => controlChoices.controls.find((control) => control.id === id))
      .filter((control): control is NonNullable<typeof control> => control !== undefined);
    if (selectedControlIds.length > 0 && pinTargets.length !== selectedControlIds.length) {
      setError("Reload the controls list and choose again.");
      return;
    }

    setError(null);
    let uploaded = storedUpload;
    if (uploaded === null && file) {
      setBusy(true);
      controller.current?.abort();
      const currentController = new AbortController();
      controller.current = currentController;
      try {
        const result = await uploadDocument(access, file, target.kind === "new"
          ? { kind: "new", input: { title: title.trim(), classification, ownerMemberId } }
          : { kind: "version", documentId: target.documentId }, getRequestId("document"), currentController.signal);
        if (currentController.signal.aborted) return;
        rotateRequestId();
        uploaded = {
          documentId: result.document.id,
          title: result.document.title,
          version: result.version.version,
        };
        setStoredUpload(uploaded);
      } catch (failure) {
        if (currentController.signal.aborted) return;
        if (failure instanceof ApiError && failure.status === 401) {
          onAccessChange(failure);
          return;
        }
        const reason = failure instanceof ApiError ? failure.reason : undefined;
        if (reason === STORAGE_UNAVAILABLE) {
          onStorageUnavailable();
          return;
        }
        setError((reason && uploadFailureMessages[reason]) ?? "The document could not be uploaded. Try again.");
        return;
      } finally {
        if (!currentController.signal.aborted) setBusy(false);
      }
    }
    if (uploaded === null) return;

    if (pinTargets.length > 0 && evidenceOn) {
      await pinAction.pin(
        { documentId: uploaded.documentId, version: uploaded.version, evidenceOn },
        { afterUpload: true, controls: pinTargets },
      );
      return;
    }
    onUploaded(uploaded.documentId, target.kind === "new"
      ? `${uploaded.title} uploaded.`
      : `Version ${uploaded.version} of ${uploaded.title} uploaded.`);
  }

  const isVersion = target?.kind === "version";
  const heading = isVersion ? "Upload new version" : isBatch ? "Upload documents" : "Upload document";
  const submitLabel = storedUpload !== null
    ? "Pin to control"
    : isVersion
      ? "Upload version"
      : isBatch
        ? `Upload ${files.length} documents`
        : "Upload document";
  const fileLocked = busy || pinAction.busy || storedUpload !== null;

  return (
    <FormDrawer
      isOpen={isOpen}
      title={heading}
      subtitle={target?.kind === "version" ? target.title : undefined}
      onClose={() => onClose(storedUpload?.documentId)}
      onSubmit={() => void submit()}
      submitLabel={submitLabel}
      isSubmitting={busy || pinAction.busy}
      isDirty={
        files.length > 0
        || title !== ""
        || classification !== "internal"
        || ownerMemberId !== access.memberId
        || selectedControlIds.length > 0
      }
      disabledReason={submitted && missing ? missing : undefined}
      error={error ?? (pinAction.error || undefined)}
    >
      <FileDropzone
        label={target?.kind === "new" ? "Files" : "File"}
        files={files}
        isMultiple={target?.kind === "new"}
        onChange={(next) => {
          setFiles(next);
          const first = next[0];
          if (first && next.length === 1 && target?.kind === "new" && !title.trim()) setTitle(titleFromFile(first.name));
        }}
        accept={limits ? acceptedFiles(limits) : undefined}
        description={limits
          ? `${allowedTypesText(limits)}, up to ${formatBytes(limits.maxBytes)} each.${
            target?.kind === "new" ? " Several files become several documents, each titled by its file name." : ""}`
          : undefined}
        states={busy && !isBatch && file ? { [fileKey(file)]: { kind: "uploading" } } : fileStates}
        problemFor={problemFor}
        status={submitted && fileProblem ? { type: "error", message: fileProblem } : undefined}
        isDisabled={fileLocked}
      />
      {target?.kind === "new" && (
        <>
          {isBatch ? null : <TextInput
            label="Title"
            value={title}
            onChange={setTitle}
            status={submitted && titleProblem ? { type: "error", message: titleProblem } : undefined}
            isDisabled={fileLocked}
          />}
          <Selector
            label="Classification"
            value={classification}
            onChange={(value) => { if (value) setClassification(value as Classification); }}
            options={(Object.keys(classificationLabels) as Classification[]).map((value) => ({
              value,
              label: classificationLabels[value],
            }))}
            isDisabled={fileLocked}
          />
          <PersonPicker
            access={access}
            role="operator"
            label="Owner"
            value={ownerMemberId}
            onChange={setOwnerMemberId}
            onAuthFailure={onAccessChange}
            isRequired
            status={submitted && ownerProblem ? { type: "error", message: ownerProblem } : undefined}
            isDisabled={fileLocked}
          />
        </>
      )}
      {canPin && !isBatch && (
        <ControlPinFields
          label="Pin to controls"
          isOptional
          controls={controlChoices.controls}
          isLoading={controlChoices.isLoading}
          isDenied={controlChoices.isDenied}
          isLoadError={controlChoices.isLoadError}
          hasNextPage={controlChoices.hasNextPage}
          isFetchingNextPage={controlChoices.isFetchingNextPage}
          onOpenMenu={() => setControlsRequested(true)}
          onFetchNextPage={() => void controlChoices.fetchNextPage()}
          onRetryLoad={() => void controlChoices.refetch()}
          selectedIds={selectedControlIds}
          onSelectIds={handleSelectControls}
          evidenceOn={evidenceOn}
          onEvidenceOnChange={setEvidenceOn}
          evidenceOnProblem={submitted ? dateProblem : null}
          isDisabled={busy || pinAction.busy}
        />
      )}
    </FormDrawer>
  );
}
