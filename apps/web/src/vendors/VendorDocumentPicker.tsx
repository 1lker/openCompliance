import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState, type RefObject } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { allowedTypesText, uploadFailureMessages } from "../evidence-documents/DocumentUploadDrawer";
import {
  acceptedFiles,
  classificationLabels,
  declaredContentType,
  formatBytes,
  listDocuments,
  loadDocument,
  uploadDocument,
  type Classification,
  type DocumentLimits,
  type DocumentVersion,
  type EvidenceDocument,
} from "../evidence-documents/transport";
import { TITLE_MAX } from "../shared/limits";
import { useIsNarrow } from "../ui/breakpoints";
import { formatDate } from "../ui/format";
import { Actions, ContentStack, PageFailure } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { reachesSection } from "../workspace-session/capabilities";
import { characterCount } from "./catalog";

const STORAGE_UNAVAILABLE = "document_storage_unavailable";

/** One exact document version chosen for a vendor review. */
export interface DocumentVersionChoice {
  documentId: string;
  version: number;
  title: string;
  uploadedThrough?: string;
}

/** Which document slot of a vendor review is currently choosing or uploading a version. */
export type ReviewDocumentKind = "report" | "questionnaire" | "certificate";

/** Whether the vendor document picker chooses an existing Evidence document or uploads a new file in place. */
export type VendorDocumentPickerMode = "existing" | "upload";

export const reviewDocumentPickerTitles: Record<ReviewDocumentKind, string> = {
  report: "Choose report",
  questionnaire: "Choose questionnaire",
  certificate: "Choose certificate document",
};

export const reviewDocumentUploadTitles: Record<ReviewDocumentKind, string> = {
  report: "Upload report",
  questionnaire: "Upload questionnaire",
  certificate: "Upload certificate document",
};

export const reviewDocumentPickerSubtitle = "The review points at this exact version and never copies it.";
export const reviewDocumentUploadSubtitle = "Stored in Evidence documents and attached to this review.";

type PickerLoadError =
  | { kind: "documents"; message: string; before: string | null }
  | { kind: "versions"; message: string; documentId: string; before: string | null };

function titleFromFile(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(0, dot) : name;
}

/**
 * Manages paged document search, version loading, and inline file upload for picking or uploading
 * one document version inside the open vendor review drawer or questionnaire page. Resets cleanly
 * when closed and aborts stale reads when superseded.
 */
export function useVendorDocumentPicker(
  isOpen: boolean,
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  initialMode: VendorDocumentPickerMode = "existing",
) {
  const canUpload = access.workspaceId !== "demo" && reachesSection(access, "evidenceDocuments");
  const resolvedInitialMode: VendorDocumentPickerMode = canUpload ? initialMode : "existing";
  const [mode, setMode] = useState<VendorDocumentPickerMode>(resolvedInitialMode);
  const [search, setSearch] = useState("");
  const [documents, setDocuments] = useState<EvidenceDocument[]>();
  const [limits, setLimits] = useState<DocumentLimits | null>(null);
  const [storageSetUp, setStorageSetUp] = useState<boolean | null>(null);
  const [olderDocuments, setOlderDocuments] = useState<string | null>(null);
  const [loadingDocuments, setLoadingDocuments] = useState(false);
  const [chosen, setChosen] = useState<EvidenceDocument>();
  const [versions, setVersions] = useState<DocumentVersion[]>();
  const [olderVersions, setOlderVersions] = useState<string | null>(null);
  const [loadingVersions, setLoadingVersions] = useState(false);
  const [version, setVersion] = useState<number>();
  const [loadError, setLoadError] = useState<PickerLoadError | null>(null);

  // Inline upload state
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [classification, setClassification] = useState<Classification>("internal");
  const [ownerMemberId, setOwnerMemberId] = useState(access.memberId);
  const [uploadSubmitted, setUploadSubmitted] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);

  const documentsRead = useRef<AbortController | null>(null);
  const versionsRead = useRef<AbortController | null>(null);
  const uploadController = useRef<AbortController | null>(null);
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;

  const { getRequestId, rotateRequestId } = useStableRequestId(JSON.stringify([
    file && [file.name, file.size, file.type, file.lastModified],
    title.trim(),
    classification,
    ownerMemberId,
  ]));

  function readDocuments(term: string, before: string | null) {
    documentsRead.current?.abort();
    const controller = new AbortController();
    documentsRead.current = controller;
    setLoadingDocuments(true);
    setLoadError(null);
    listDocuments({ search: term, classification: null }, before, controller.signal).then(
      (page) => {
        if (controller.signal.aborted) return;
        setLimits(page.limits ?? null);
        setStorageSetUp(page.limits !== null);
        setDocuments((current) => before && current
          ? [...current, ...page.documents.filter((item) => !current.some(({ id }) => id === item.id))]
          : page.documents);
        setOlderDocuments(page.nextBefore);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          onAccessChangeRef.current(failure);
          return;
        }
        setLoadError({ kind: "documents", message: "Could not load documents.", before });
      },
    ).finally(() => {
      if (!controller.signal.aborted) setLoadingDocuments(false);
    });
    return controller;
  }

  function readVersions(id: string, before: string | null) {
    versionsRead.current?.abort();
    const controller = new AbortController();
    versionsRead.current = controller;
    setLoadingVersions(true);
    setLoadError(null);
    loadDocument(id, before, controller.signal).then(
      (detail) => {
        if (controller.signal.aborted) return;
        setLimits(detail.limits ?? null);
        setStorageSetUp(detail.limits !== null);
        setVersions((current) => before && current
          ? [...current, ...detail.versions.filter((item) => !current.some((existing) => existing.version === item.version))]
          : detail.versions);
        setOlderVersions(detail.nextBefore);
        if (!before) setVersion(detail.versions[0]?.version);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          onAccessChangeRef.current(failure);
          return;
        }
        setLoadError({ kind: "versions", message: "Could not load the document's versions.", documentId: id, before });
      },
    ).finally(() => {
      if (!controller.signal.aborted) setLoadingVersions(false);
    });
  }

  useEffect(() => {
    if (isOpen) {
      setMode(resolvedInitialMode);
      return;
    }
    documentsRead.current?.abort();
    versionsRead.current?.abort();
    uploadController.current?.abort();
    setMode(resolvedInitialMode);
    setSearch("");
    setDocuments(undefined);
    setLimits(null);
    setStorageSetUp(null);
    setOlderDocuments(null);
    setLoadingDocuments(false);
    setChosen(undefined);
    setVersions(undefined);
    setOlderVersions(null);
    setLoadingVersions(false);
    setVersion(undefined);
    setLoadError(null);
    setFile(null);
    setTitle("");
    setClassification("internal");
    setOwnerMemberId(access.memberId);
    setUploadSubmitted(false);
    setUploading(false);
    setUploadError(null);
  }, [isOpen, resolvedInitialMode, access.memberId]);

  useEffect(() => {
    if (!isOpen) return;
    setDocuments(undefined);
    setOlderDocuments(null);
    const controller = readDocuments(search, null);
    return () => controller.abort();
  }, [isOpen, search]);

  useEffect(() => () => {
    documentsRead.current?.abort();
    versionsRead.current?.abort();
    uploadController.current?.abort();
  }, []);

  function chooseDocument(id: string) {
    const next = documents?.find((item) => item.id === id) ?? (chosen?.id === id ? chosen : undefined);
    if (!next) return;
    setChosen(next);
    setVersion(undefined);
    setVersions(undefined);
    setOlderVersions(null);
    readVersions(id, null);
  }

  function retry() {
    if (!loadError) return;
    if (loadError.kind === "documents") readDocuments(search, loadError.before);
    else readVersions(loadError.documentId, loadError.before);
  }

  function selectFile(next: File | File[] | null) {
    const picked = Array.isArray(next) ? next[0] ?? null : next;
    setFile(picked);
    setUploadError(null);
    if (picked && !title.trim()) setTitle(titleFromFile(picked.name));
  }

  const documentOptions = [
    ...(chosen && !documents?.some(({ id }) => id === chosen.id) ? [chosen] : []),
    ...(documents ?? []),
  ].map((document) => ({ value: document.id, label: document.title }));

  const versionOptions = (versions ?? []).map((item) => ({
    value: String(item.version),
    label: `Version ${item.version}, uploaded ${formatDate(item.uploadedAt)}${
      item.uploadedThrough ? ` through the API token ${item.uploadedThrough}` : ""}`,
  }));

  const chosenVersion = chosen && version !== undefined
    ? versions?.find((item) => item.version === version)
    : undefined;

  const selectedChoice: DocumentVersionChoice | null = chosen && version !== undefined
    ? {
      documentId: chosen.id,
      version,
      title: chosen.title,
      ...(chosenVersion?.uploadedThrough ? { uploadedThrough: chosenVersion.uploadedThrough } : {}),
    }
    : null;

  const existingDisabledReason = !chosen
    ? documents !== undefined && documents.length === 0 && !search.trim() && !loadError
      ? "No documents are available to choose."
      : "Choose a document."
    : loadingVersions && version === undefined
      ? "Loading document versions."
      : version === undefined
        ? versions !== undefined && versions.length === 0
          ? "This document has no versions."
          : "Choose a version."
        : undefined;

  const fileProblem = file === null
    ? "Choose a file to upload."
    : file.size === 0
      ? "This file is empty."
      : limits !== null && file.size > limits.maxBytes
        ? `This file is ${formatBytes(file.size)}; the limit is ${formatBytes(limits.maxBytes)}.`
        : limits !== null && !limits.contentTypes.includes(declaredContentType(file))
          ? `Upload ${allowedTypesText(limits)}.`
          : null;
  const titleProblem = !title.trim()
    ? "Enter a document title."
    : characterCount(title.trim()) > TITLE_MAX
      ? `Use ${TITLE_MAX} characters or fewer.`
      : null;
  const ownerProblem = !ownerMemberId ? "Choose the owner." : null;
  const uploadMissing = fileProblem ?? titleProblem ?? ownerProblem;

  async function uploadAndSelect(): Promise<DocumentVersionChoice | null> {
    if (storageSetUp !== true) return null;
    setUploadSubmitted(true);
    if (uploadMissing || !file) return null;
    setUploading(true);
    setUploadError(null);
    uploadController.current?.abort();
    const controller = new AbortController();
    uploadController.current = controller;
    try {
      const result = await uploadDocument(
        access,
        file,
        { kind: "new", input: { title: title.trim(), classification, ownerMemberId } },
        getRequestId("document"),
        controller.signal,
      );
      if (controller.signal.aborted) return null;
      rotateRequestId();
      return {
        documentId: result.document.id,
        version: result.version.version,
        title: result.document.title,
        ...(result.version.uploadedThrough ? { uploadedThrough: result.version.uploadedThrough } : {}),
      };
    } catch (failure) {
      if (controller.signal.aborted) return null;
      if (failure instanceof ApiError && failure.status === 401) {
        onAccessChangeRef.current(failure);
        return null;
      }
      const reason = failure instanceof ApiError ? failure.reason : undefined;
      if (reason === STORAGE_UNAVAILABLE) {
        setStorageSetUp(false);
        setLimits(null);
        setUploadError(null);
        return null;
      }
      setUploadError((reason && uploadFailureMessages[reason]) ?? "The document could not be uploaded. Try again.");
      return null;
    } finally {
      if (!controller.signal.aborted) setUploading(false);
    }
  }

  const isExistingDirty = search !== "" || chosen !== undefined;
  const isUploadDirty = storageSetUp === true
    && (file !== null || title !== "" || classification !== "internal" || ownerMemberId !== access.memberId);
  const uploadUnavailable = mode === "upload" && storageSetUp === false;

  return {
    access,
    canUpload,
    mode,
    setMode: (next: VendorDocumentPickerMode) => {
      if (!canUpload && next === "upload") return;
      setMode(next);
      setUploadError(null);
    },
    limits,
    storageSetUp,
    uploadUnavailable,
    search,
    setSearch,
    documents,
    documentId: chosen?.id,
    documentOptions,
    olderDocuments,
    loadingDocuments,
    loadMoreDocuments: () => { if (olderDocuments) readDocuments(search, olderDocuments); },
    chooseDocument,
    versions,
    version,
    setVersion,
    versionOptions,
    olderVersions,
    loadingVersions,
    loadOlderVersions: () => { if (chosen && olderVersions) readVersions(chosen.id, olderVersions); },
    loadError,
    retry,
    file,
    selectFile,
    title,
    setTitle: (next: string) => { setTitle(next); setUploadError(null); },
    classification,
    setClassification,
    ownerMemberId,
    setOwnerMemberId,
    fileProblem: uploadSubmitted ? fileProblem : null,
    titleProblem: uploadSubmitted ? titleProblem : null,
    ownerProblem: uploadSubmitted ? ownerProblem : null,
    uploading,
    uploadError,
    uploadAndSelect,
    onAccessChange,
    isDirty: isExistingDirty || isUploadDirty,
    isSubmitDisabled: mode === "upload" ? storageSetUp !== true : !selectedChoice,
    disabledReason: mode === "upload"
      ? (storageSetUp === true && uploadSubmitted && uploadMissing ? uploadMissing : undefined)
      : existingDisabledReason,
    selectedChoice,
  };
}

export type VendorDocumentPickerState = ReturnType<typeof useVendorDocumentPicker>;

/**
 * In-drawer document version selector and inline file uploader for a vendor review or
 * questionnaire. Renders inside one `FormDrawer` so picking or uploading a document never stacks
 * a second modal drawer or forces a detour to Evidence.
 */
export function VendorDocumentPickerFields({ picker, containerRef }: {
  picker: VendorDocumentPickerState;
  containerRef: RefObject<HTMLDivElement | null>;
}) {
  const narrow = useIsNarrow();
  const documentPlaceholder = !picker.documents
    ? "Loading documents"
    : picker.documents.length === 0
      ? picker.search.trim() ? "No documents match" : "No documents available"
      : "Choose a document";

  const versionPlaceholder = !picker.documentId
    ? "Choose a document first"
    : picker.loadingVersions && !picker.versions
      ? "Loading versions"
      : picker.versions && picker.versions.length === 0
        ? "No versions available"
        : "Choose a version";

  return (
    <ContentStack containerRef={containerRef} tabIndex={-1}>
      {picker.canUpload && (
        <RadioList
          label="Document source"
          value={picker.mode}
          orientation={narrow ? "vertical" : "horizontal"}
          isDisabled={picker.uploading}
          onChange={(value) => picker.setMode(value as VendorDocumentPickerMode)}
        >
          <RadioListItem value="existing" label="Choose existing document" />
          <RadioListItem value="upload" label="Upload a file" />
        </RadioList>
      )}
      {picker.mode === "upload" ? (
        picker.storageSetUp === false ? (
          <NotSetUp
            capability="Document storage"
            consequence="Files cannot be uploaded or downloaded until private storage is set up."
            access={picker.access}
          />
        ) : picker.storageSetUp === null && picker.loadError ? (
          <PageFailure
            kind="load"
            title={picker.loadError.message}
            isRetrying={picker.loadingDocuments}
            onRetry={() => {
              containerRef.current?.focus();
              picker.retry();
            }}
          />
        ) : picker.storageSetUp === null ? (
          <RegionSkeleton label="Checking document storage" rows={3} />
        ) : (
          <>
            <FileInput
              label="File"
              value={picker.file}
              onChange={picker.selectFile}
              accept={picker.limits ? acceptedFiles(picker.limits) : undefined}
              description={picker.limits ? `${allowedTypesText(picker.limits)}, up to ${formatBytes(picker.limits.maxBytes)}.` : undefined}
              status={picker.fileProblem ? { type: "error", message: picker.fileProblem } : undefined}
              isDisabled={picker.uploading}
            />
            <TextInput
              label="Title"
              value={picker.title}
              onChange={picker.setTitle}
              status={picker.titleProblem ? { type: "error", message: picker.titleProblem } : undefined}
              isDisabled={picker.uploading}
            />
            <Selector
              label="Classification"
              value={picker.classification}
              onChange={(value) => { if (value) picker.setClassification(value as Classification); }}
              options={(Object.keys(classificationLabels) as Classification[]).map((value) => ({
                value,
                label: classificationLabels[value],
              }))}
              isDisabled={picker.uploading}
            />
            <PersonPicker
              access={picker.access}
              role="operator"
              label="Owner"
              value={picker.ownerMemberId}
              onChange={picker.setOwnerMemberId}
              onAuthFailure={picker.onAccessChange}
              isRequired
              status={picker.ownerProblem ? { type: "error", message: picker.ownerProblem } : undefined}
              isDisabled={picker.uploading}
            />
          </>
        )
      ) : (
        <>
          {picker.loadError && (
            <PageFailure
              kind="load"
              title={picker.loadError.message}
              isRetrying={picker.loadingDocuments || picker.loadingVersions}
              onRetry={() => {
                containerRef.current?.focus();
                picker.retry();
              }}
            />
          )}
          <TextInput
            label="Search documents"
            type="search"
            startIcon="search"
            hasClear
            value={picker.search}
            onChange={picker.setSearch}
            onKeyDown={(event) => {
              if (event.key === "Enter") event.preventDefault();
            }}
            isOptional
          />
          <Selector
            label="Document"
            placeholder={documentPlaceholder}
            value={picker.documentId ?? ""}
            onChange={(value) => { if (value) picker.chooseDocument(value); }}
            options={picker.documentOptions}
            isDisabled={picker.documentOptions.length === 0}
          />
          {picker.olderDocuments && (
            <Actions>
              <Button
                label="Load more documents"
                variant="secondary"
                isLoading={picker.loadingDocuments}
                onClick={picker.loadMoreDocuments}
              />
            </Actions>
          )}
          <Selector
            label="Version"
            placeholder={versionPlaceholder}
            value={picker.version === undefined ? "" : String(picker.version)}
            onChange={(value) => { if (value) picker.setVersion(Number(value)); }}
            options={picker.versionOptions}
            isDisabled={!picker.versions || picker.versions.length === 0}
          />
          {picker.documentId && picker.olderVersions && (
            <Actions>
              <Button
                label="Load older versions"
                variant="secondary"
                isLoading={picker.loadingVersions}
                onClick={picker.loadOlderVersions}
              />
            </Actions>
          )}
        </>
      )}
    </ContentStack>
  );
}
