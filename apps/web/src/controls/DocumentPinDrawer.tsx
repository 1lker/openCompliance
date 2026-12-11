import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { FileInput } from "@astryxdesign/core/FileInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector, SelectorOption, type SelectorOptionData } from "@astryxdesign/core/Selector";
import type { ElementSize } from "@astryxdesign/core/SizeContext";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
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
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { ApiError } from "../shared/apiError";
import { isValidText } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { DateField } from "../ui/DateField";
import { formatDate } from "../ui/format";
import { Actions, PageFailure } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { reachesSection } from "../workspace-session/capabilities";
import type { PinChoice } from "./documentPinsTransport";
import { isControlDate } from "./transport";

const STORAGE_UNAVAILABLE = "document_storage_unavailable";

/** Whether the drawer picks an existing Evidence document or uploads a new file in place. */
export type DocumentPinMode = "existing" | "upload";

/** One exact document version, as chosen without an evidence date. */
export interface DocumentVersionChoice {
  documentId: string;
  version: number;
  title: string;
  uploadedThrough?: string;
}

type DocumentPinDrawerProps = {
  isOpen: boolean;
  busy: boolean;
  error: string;
  onClose: () => void;
  access?: WorkspaceAccess;
  onAccessError?: (failure: unknown) => boolean;
  label?: string;
  subtitle?: string;
  submitLabel?: string;
  uploadSubmitLabel?: string;
  initialMode?: DocumentPinMode;
  /** Optional inclusive UTC date range that Evidence date must fall inside (e.g. an evidence period). */
  periodRange?: { start: ISODateString; end: ISODateString };
  /** Element size for the controls inside the drawer; overlays do not inherit it from the page. */
  size?: ElementSize;
} & (
  | { evidenceDate?: true; onPin: (choice: PinChoice) => void }
  | { evidenceDate: false; onPin: (choice: DocumentVersionChoice) => void }
);

function renderWrappedValue(option: SelectorOptionData) {
  return <BreakAtSeparators value={option.label ?? option.value} />;
}

function renderWrappedOption(option: SelectorOptionData) {
  return <SelectorOption label={renderWrappedValue(option)} />;
}

function titleFromFile(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(0, dot) : name;
}

/**
 * Chooses one exact document version — or uploads a new file in place into Evidence documents —
 * with paged documents and paged versions. By default it pins the version to a control with the
 * date the evidence is about; with `evidenceDate={false}` it only returns the chosen version,
 * for records that point at a version without a date of their own.
 */
export function DocumentPinDrawer(props: DocumentPinDrawerProps) {
  const {
    isOpen,
    busy,
    error,
    onClose,
    label = "Pin document",
    subtitle = "The control keeps this exact version, even after newer ones are uploaded.",
    submitLabel = "Pin version",
    uploadSubmitLabel,
    initialMode = "existing",
    periodRange,
    size,
  } = props;
  const withDate = props.evidenceDate !== false;
  const narrow = useIsNarrow();
  const route = useWorkspaceRoute();
  const access = props.access ?? route.access;
  const canUpload = access !== undefined && access.workspaceId !== "demo" && reachesSection(access, "evidenceDocuments");
  const resolvedInitialMode: DocumentPinMode = canUpload ? initialMode : "existing";

  const [mode, setMode] = useState<DocumentPinMode>(resolvedInitialMode);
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
  const [evidenceOn, setEvidenceOn] = useState<ISODateString>();
  const [loadError, setLoadError] = useState("");
  const [submitted, setSubmitted] = useState(false);

  // Inline file upload fields (reusing Submit evidence's pattern)
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [classification, setClassification] = useState<Classification>("internal");
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState("");

  const documentsRead = useRef<AbortController | null>(null);
  const versionsRead = useRef<AbortController | null>(null);
  const uploadController = useRef<AbortController | null>(null);
  const uploadedRef = useRef<{ key: string; choice: DocumentVersionChoice } | null>(null);
  const onAccessErrorRef = useRef(props.onAccessError);
  onAccessErrorRef.current = props.onAccessError;
  const onAccessChangeRef = useRef(route.onAccessChange);
  onAccessChangeRef.current = route.onAccessChange;

  const documentId = chosen?.id;
  const trimmedTitle = title.trim();
  const uploadKey = JSON.stringify([
    file && [file.name, file.size, file.type, file.lastModified],
    trimmedTitle,
    classification,
    access?.memberId ?? "",
  ]);
  const { getRequestId, rotateRequestId } = useStableRequestId(uploadKey);

  useEffect(() => {
    if (!isOpen) return;
    setMode(resolvedInitialMode);
    setSearch("");
    setLimits(null);
    setStorageSetUp(null);
    setChosen(undefined);
    setVersion(undefined);
    setVersions(undefined);
    setOlderVersions(null);
    setLoadingVersions(false);
    setEvidenceOn(undefined);
    setSubmitted(false);
    setLoadError("");
    setFile(null);
    setTitle("");
    setClassification("internal");
    setUploading(false);
    setUploadError("");
    uploadedRef.current = null;
    versionsRead.current?.abort();
    uploadController.current?.abort();
  }, [isOpen, resolvedInitialMode]);

  function handleAuthFailure(failure: unknown): boolean {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      if (!onAccessErrorRef.current?.(failure)) onAccessChangeRef.current(failure);
      return true;
    }
    return false;
  }

  function readDocuments(term: string, before: string | null) {
    documentsRead.current?.abort();
    const controller = new AbortController();
    documentsRead.current = controller;
    setLoadingDocuments(true);
    setLoadError("");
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
        if (controller.signal.aborted || handleAuthFailure(failure)) return;
        setLoadError("Could not load documents.");
      },
    ).finally(() => { if (!controller.signal.aborted) setLoadingDocuments(false); });
    return controller;
  }

  useEffect(() => {
    if (!isOpen) return;
    setDocuments(undefined);
    const controller = readDocuments(search, null);
    return () => controller.abort();
  }, [isOpen, search]);

  useEffect(() => () => {
    documentsRead.current?.abort();
    versionsRead.current?.abort();
    uploadController.current?.abort();
  }, []);

  function readVersions(id: string, before: string | null) {
    versionsRead.current?.abort();
    const controller = new AbortController();
    versionsRead.current = controller;
    setLoadingVersions(true);
    setLoadError("");
    loadDocument(id, before, controller.signal).then(
      (detail) => {
        if (controller.signal.aborted) return;
        setLimits(detail.limits ?? null);
        setStorageSetUp(detail.limits !== null);
        setVersions((current) => before && current ? [...current, ...detail.versions] : detail.versions);
        setOlderVersions(detail.nextBefore);
        if (!before) setVersion(detail.versions[0]?.version);
      },
      (failure: unknown) => {
        if (controller.signal.aborted || handleAuthFailure(failure)) return;
        setLoadError("Could not load the document's versions.");
      },
    ).finally(() => { if (!controller.signal.aborted) setLoadingVersions(false); });
  }

  function chooseDocument(id: string) {
    const next = documents?.find((item) => item.id === id);
    if (!next) return;
    setChosen(next);
    setVersion(undefined);
    setVersions(undefined);
    setOlderVersions(null);
    readVersions(id, null);
  }

  const documentOptions = [
    ...(chosen && !documents?.some(({ id }) => id === chosen.id) ? [chosen] : []),
    ...(documents ?? []),
  ].map((document) => ({ value: document.id, label: document.title }));

  const waitingForVersions = mode === "existing" && Boolean(documentId) && loadingVersions && version === undefined;
  const locked = busy || uploading;

  const dateProblem = !withDate
    ? null
    : !evidenceOn || !isControlDate(evidenceOn)
      ? "Enter the evidence date."
      : periodRange && (evidenceOn < periodRange.start || evidenceOn > periodRange.end)
        ? `Enter a date between ${formatDate(periodRange.start)} and ${formatDate(periodRange.end)}.`
        : null;

  const fileProblem = file === null
    ? "Choose a file to upload."
    : file.size === 0
      ? "This file is empty."
      : limits !== null && file.size > limits.maxBytes
        ? `This file is ${formatBytes(file.size)}; the limit is ${formatBytes(limits.maxBytes)}.`
        : limits !== null && !limits.contentTypes.includes(declaredContentType(file))
          ? `Upload ${allowedTypesText(limits)}.`
          : null;

  const titleProblem = !trimmedTitle
    ? "Enter a document title."
    : !isValidText(trimmedTitle, TITLE_MAX)
      ? `Enter a title of up to ${TITLE_MAX} characters.`
      : null;

  const existingMissing = !documentId
    ? "Choose a document."
    : waitingForVersions
      ? null
      : !version
        ? "Choose a version."
        : dateProblem;

  const uploadMissing = fileProblem ?? titleProblem ?? dateProblem;
  const missing = mode === "upload" ? uploadMissing : existingMissing;

  function emitChoice(choice: DocumentVersionChoice) {
    if (props.evidenceDate === false) {
      props.onPin(choice);
    } else if (evidenceOn) {
      props.onPin({ documentId: choice.documentId, version: choice.version, evidenceOn });
    }
  }

  async function submitUpload() {
    if (locked || !access || storageSetUp !== true || uploadMissing || !file) return;
    if (withDate && !evidenceOn) return;
    if (uploadedRef.current?.key === uploadKey) {
      emitChoice(uploadedRef.current.choice);
      return;
    }
    uploadController.current?.abort();
    const controller = new AbortController();
    uploadController.current = controller;
    setUploading(true);
    setUploadError("");
    try {
      const result = await uploadDocument(
        access,
        file,
        { kind: "new", input: { title: trimmedTitle, classification, ownerMemberId: access.memberId } },
        getRequestId("document"),
        controller.signal,
      );
      if (controller.signal.aborted) return;
      rotateRequestId();
      const choice: DocumentVersionChoice = {
        documentId: result.document.id,
        version: result.version.version,
        title: result.document.title,
        ...(result.version.uploadedThrough ? { uploadedThrough: result.version.uploadedThrough } : {}),
      };
      uploadedRef.current = { key: uploadKey, choice };
      setUploading(false);
      emitChoice(choice);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (handleAuthFailure(failure)) return;
      const reason = failure instanceof ApiError ? failure.reason : undefined;
      if (reason === STORAGE_UNAVAILABLE) {
        setStorageSetUp(false);
        setLimits(null);
        setUploadError("");
        return;
      }
      setUploadError((reason && uploadFailureMessages[reason]) ?? "The document could not be uploaded. Try again.");
    } finally {
      if (!controller.signal.aborted) setUploading(false);
    }
  }

  function submit() {
    setSubmitted(true);
    if (mode === "upload") {
      void submitUpload();
      return;
    }
    if (locked || waitingForVersions || existingMissing || !documentId || !version || !chosen) return;
    const chosenVersion = versions?.find((item) => item.version === version);
    emitChoice({
      documentId,
      version,
      title: chosen.title,
      ...(chosenVersion?.uploadedThrough ? { uploadedThrough: chosenVersion.uploadedThrough } : {}),
    });
  }

  const versionPlaceholder = !documentId
    ? "Choose a document first"
    : loadingVersions && !versions
      ? "Loading versions"
      : versions && versions.length === 0
        ? "No versions available"
        : "Choose a version";

  const activeSubmitLabel = mode === "upload"
    ? (uploadSubmitLabel ?? (submitLabel === "Link version" ? "Upload and link" : "Upload and pin"))
    : submitLabel;

  const isDirty = search !== ""
    || chosen !== undefined
    || file !== null
    || title !== ""
    || classification !== "internal"
    || evidenceOn !== undefined;

  const isSubmitDisabled = waitingForVersions || (mode === "upload" && storageSetUp !== true);
  const bannerError = error || uploadError || (mode === "existing" ? loadError : "") || undefined;
  const showDateField = withDate && (mode === "existing" || storageSetUp === true);

  return (
    <FormDrawer
      isOpen={isOpen}
      title={label}
      subtitle={subtitle}
      size="wide"
      controlSize={size}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={activeSubmitLabel}
      isSubmitting={locked}
      isSubmitDisabled={isSubmitDisabled}
      isDirty={isDirty}
      disabledReason={submitted && missing && !isSubmitDisabled ? missing : undefined}
      error={bannerError}
    >
      {canUpload && (
        <RadioList
          label="Document source"
          value={mode}
          orientation={narrow ? "vertical" : "horizontal"}
          isDisabled={locked}
          onChange={(value) => {
            setMode(value as DocumentPinMode);
            setSubmitted(false);
            setUploadError("");
          }}
        >
          <RadioListItem value="existing" label="Choose existing document" />
          <RadioListItem value="upload" label="Upload a file" />
        </RadioList>
      )}
      {mode === "upload" ? (
        storageSetUp === false && access ? (
          <NotSetUp
            capability="Document storage"
            consequence="Files cannot be uploaded or downloaded until private storage is set up."
            access={access}
          />
        ) : storageSetUp === null && loadError ? (
          <PageFailure
            kind="load"
            title={loadError}
            isRetrying={loadingDocuments}
            onRetry={() => readDocuments(search, null)}
          />
        ) : storageSetUp === null ? (
          <RegionSkeleton label="Checking document storage" rows={3} />
        ) : (
          <>
            <FileInput
              label="File"
              value={file}
              onChange={(next) => {
                const picked = Array.isArray(next) ? next[0] ?? null : next;
                setFile(picked);
                setUploadError("");
                if (picked && !title.trim()) setTitle(titleFromFile(picked.name));
              }}
              accept={limits ? acceptedFiles(limits) : undefined}
              description={limits ? `${allowedTypesText(limits)}, up to ${formatBytes(limits.maxBytes)}.` : undefined}
              status={submitted && fileProblem ? { type: "error", message: fileProblem } : undefined}
              isDisabled={locked}
            />
            <TextInput
              label="Title"
              value={title}
              onChange={(next) => {
                setTitle(next);
                setUploadError("");
              }}
              status={submitted && titleProblem ? { type: "error", message: titleProblem } : undefined}
              isDisabled={locked}
            />
            <Selector
              label="Classification"
              value={classification}
              onChange={(value) => { if (value) setClassification(value as Classification); }}
              options={(Object.keys(classificationLabels) as Classification[]).map((value) => ({
                value,
                label: classificationLabels[value],
              }))}
              isDisabled={locked}
            />
          </>
        )
      ) : (
        <>
          <TextInput
            label="Search documents"
            type="search"
            value={search}
            onChange={setSearch}
            isOptional
            isDisabled={locked}
          />
          <Selector
            label="Document"
            placeholder={!documents ? "Loading documents" : documents.length === 0 ? "No documents match" : "Choose a document"}
            value={documentId ?? ""}
            onChange={(value) => { if (value) chooseDocument(value); }}
            options={documentOptions}
            renderOption={renderWrappedOption}
            renderValue={renderWrappedValue}
            status={submitted && !documentId ? { type: "error", message: "Choose a document." } : undefined}
            isDisabled={locked || documentOptions.length === 0}
          />
          {olderDocuments && (
            <Actions>
              <Button label="Load more documents" variant="secondary" isDisabled={locked}
                isLoading={loadingDocuments} onClick={() => readDocuments(search, olderDocuments)} />
            </Actions>
          )}
          <Selector
            label="Version"
            placeholder={versionPlaceholder}
            value={version === undefined ? "" : String(version)}
            onChange={(value) => { if (value) setVersion(Number(value)); }}
            options={(versions ?? []).map((item) => ({
              value: String(item.version),
              label: `Version ${item.version}, uploaded ${formatDate(item.uploadedAt)}${
                item.uploadedThrough ? ` through the API token ${item.uploadedThrough}` : ""}`,
            }))}
            renderOption={renderWrappedOption}
            renderValue={renderWrappedValue}
            isDisabled={locked || !versions || versions.length === 0}
          />
          {documentId && olderVersions && (
            <Actions>
              <Button label="Load older versions" variant="secondary" isDisabled={locked}
                isLoading={loadingVersions} onClick={() => readVersions(documentId, olderVersions)} />
            </Actions>
          )}
        </>
      )}
      {showDateField && (
        <DateField
          label="Evidence date"
          description={periodRange
            ? `Date within ${formatDate(periodRange.start)} – ${formatDate(periodRange.end)}.`
            : "The date or period end this document is evidence for."}
          value={evidenceOn}
          onChange={setEvidenceOn}
          status={submitted && dateProblem
            ? { type: "error", message: dateProblem } : undefined}
          isDisabled={locked}
        />
      )}
    </FormDrawer>
  );
}
