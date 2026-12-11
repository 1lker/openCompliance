import type { ISODateString } from "@astryxdesign/core/Calendar";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { pinDocumentVersion } from "../controls/documentPinsTransport";
import { isControlDate } from "../controls/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import {
  canPinDocumentToControl,
  ControlPinFields,
  invalidateAfterDocumentPin,
  pinControlHref,
  pinFailureMessage,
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
  onUploaded: (documentId: string, message: string, toastHref?: string) => void;
  /** The server has no private storage after all: the page reloads and says so, instead of this form failing. */
  onStorageUnavailable: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const [file, setFile] = useState<File | null>(null);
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
  const pinRequestIds = useRef<Map<string, string>>(new Map());
  const pinnedControlIds = useRef<Set<string>>(new Set());
  const isOpen = target !== null;
  const canPin = canPinDocumentToControl(access);

  const controlChoices = usePinControlChoices(access, isOpen && canPin && controlsRequested, onAccessChange);

  useEffect(() => {
    if (!isOpen) return;
    setFile(null);
    setTitle("");
    setClassification("internal");
    setOwnerMemberId(access.memberId);
    setControlsRequested(false);
    setSelectedControlIds([]);
    setEvidenceOn(undefined);
    setStoredUpload(null);
    setSubmitted(false);
    setError(null);
    pinRequestIds.current.clear();
    pinnedControlIds.current.clear();
  }, [isOpen, access.memberId]);

  useEffect(() => () => controller.current?.abort(), []);

  const fileProblem = storedUpload !== null
    ? null
    : file === null
      ? "Choose a file to upload."
      : file.size === 0
        ? "This file is empty."
        : limits !== null && file.size > limits.maxBytes
          ? `This file is ${formatBytes(file.size)}; the limit is ${formatBytes(limits.maxBytes)}.`
          : limits !== null && !limits.contentTypes.includes(declaredContentType(file))
            ? `Upload ${allowedTypesText(limits)}.`
            : null;
  const titleProblem = storedUpload === null && target?.kind === "new" && !title.trim() ? "Enter a document title." : null;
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

  function pinRequestIdFor(controlId: string, revision: number, documentId: string, version: number, date: string): string {
    const key = `${controlId}:${revision}:${documentId}:${version}:${date}`;
    const existing = pinRequestIds.current.get(key);
    if (existing) return existing;
    const next = createRequestId("pin");
    pinRequestIds.current.set(key, next);
    return next;
  }

  function handleSelectControls(ids: string[]) {
    setSelectedControlIds(ids);
    if (ids.length > 0 && !evidenceOn) {
      setEvidenceOn(todayUtcIso());
    }
  }

  async function submit() {
    setSubmitted(true);
    if (!target || missing) return;
    if (storedUpload === null && !file) return;
    const pinTargets = selectedControlIds
      .map((id) => controlChoices.controls.find((control) => control.id === id))
      .filter((control): control is NonNullable<typeof control> => control !== undefined);
    if (selectedControlIds.length > 0 && pinTargets.length !== selectedControlIds.length) {
      setError("Reload the controls list and choose again.");
      return;
    }

    setBusy(true);
    setError(null);
    controller.current?.abort();
    const currentController = new AbortController();
    controller.current = currentController;

    let uploaded = storedUpload;
    try {
      if (uploaded === null && file) {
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
      }

      if (uploaded === null) return;

      let pinnedAny = false;
      if (pinTargets.length > 0 && evidenceOn) {
        for (const control of pinTargets) {
          if (pinnedControlIds.current.has(control.id)) continue;
          try {
            await pinDocumentVersion(
              access,
              control.id,
              control.revision,
              { documentId: uploaded.documentId, version: uploaded.version, evidenceOn },
              pinRequestIdFor(control.id, control.revision, uploaded.documentId, uploaded.version, evidenceOn),
              withRequestTimeout(currentController.signal),
            );
            if (currentController.signal.aborted) return;
            pinnedControlIds.current.add(control.id);
            pinnedAny = true;
          } catch (pinFailure) {
            if (currentController.signal.aborted) return;
            if (pinFailure instanceof ApiError && pinFailure.status === 401) {
              onAccessChange(pinFailure);
              return;
            }
            if (apiErrorCode(pinFailure) === "revision_changed") {
              void controlChoices.refetch();
            }
            if (pinnedAny) {
              invalidateAfterDocumentPin(queryClient, access, uploaded.documentId, uploaded.version);
            }
            setError(pinFailureMessage(pinFailure, control.title, true));
            return;
          }
        }
        invalidateAfterDocumentPin(queryClient, access, uploaded.documentId, uploaded.version);
      }

      const base = target.kind === "new"
        ? `${uploaded.title} uploaded`
        : `Version ${uploaded.version} of ${uploaded.title} uploaded`;
      const message = pinTargets.length === 0
        ? `${base}.`
        : pinTargets.length === 1
          ? `${base} and pinned to ${pinTargets[0]!.title}.`
          : `${base} and pinned to ${pinTargets.length} controls.`;
      const toastHref = pinTargets.length === 1 ? pinControlHref(pinTargets[0]!.id) : undefined;
      onUploaded(uploaded.documentId, message, toastHref);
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
    } finally {
      if (!currentController.signal.aborted) setBusy(false);
    }
  }

  const isVersion = target?.kind === "version";
  const heading = isVersion ? "Upload new version" : "Upload document";
  const submitLabel = storedUpload !== null
    ? "Pin to control"
    : isVersion
      ? "Upload version"
      : "Upload document";
  const fileLocked = busy || storedUpload !== null;

  return (
    <FormDrawer
      isOpen={isOpen}
      title={heading}
      size="wide"
      subtitle={target?.kind === "version" ? target.title : "Stored privately with its SHA-256 hash."}
      onClose={() => onClose(storedUpload?.documentId)}
      onSubmit={() => void submit()}
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={
        file !== null
        || title !== ""
        || classification !== "internal"
        || ownerMemberId !== access.memberId
        || selectedControlIds.length > 0
      }
      disabledReason={submitted && missing ? missing : undefined}
      error={error ?? undefined}
    >
      <FileInput
        label="File"
        value={file}
        onChange={(next) => {
          const chosen = Array.isArray(next) ? next[0] ?? null : next;
          setFile(chosen);
          if (chosen && target?.kind === "new" && !title.trim()) setTitle(titleFromFile(chosen.name));
        }}
        accept={limits ? acceptedFiles(limits) : undefined}
        description={limits ? `${allowedTypesText(limits)}, up to ${formatBytes(limits.maxBytes)}.` : undefined}
        status={submitted && fileProblem ? { type: "error", message: fileProblem } : undefined}
        isDisabled={fileLocked}
      />
      {target?.kind === "new" && (
        <>
          <TextInput
            label="Title"
            value={title}
            onChange={setTitle}
            status={submitted && titleProblem ? { type: "error", message: titleProblem } : undefined}
            isDisabled={fileLocked}
          />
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
      {canPin && (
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
          isDisabled={busy}
        />
      )}
    </FormDrawer>
  );
}
