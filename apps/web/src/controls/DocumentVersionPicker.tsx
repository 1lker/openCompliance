import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector, SelectorOption, type SelectorOptionData } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import {
  Typeahead,
  TypeaheadItem,
  type SearchableItem,
  type SearchSource,
} from "@astryxdesign/core/Typeahead";
import { useEffect, useMemo, useRef, useState, type ReactNode, type RefObject } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { allowedTypesText, uploadFailureMessages } from "../evidence-documents/uploadText";
import {
  acceptedFiles,
  classificationHelp,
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
import { codePointLength } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { useFileTitle } from "./fileTitle";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { formatDate } from "../ui/format";
import { Actions, ContentStack, PageFailure } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { reachesSection } from "../workspace-session/capabilities";
import { useMissingInput, type MissingStatus } from "../ui/forms/useMissingInput";

const STORAGE_UNAVAILABLE = "document_storage_unavailable";

/** One exact document version, chosen from Evidence documents or uploaded in place. */
export interface DocumentVersionChoice {
  documentId: string;
  version: number;
  title: string;
  uploadedThrough?: string;
}

/** Whether the picker chooses an existing Evidence document or uploads a new file in place. */
export type DocumentPickerMode = "existing" | "upload";

/** The source that offers what the record already holds; it is the caller's, not a mode of the picker. */
const ATTACHED_SOURCE = "attached";

type PickerLoadError =
  | { kind: "documents"; message: string; before: string | null }
  | { kind: "versions"; message: string; documentId: string; before: string | null };

function renderWrappedValue(option: SelectorOptionData) {
  return <BreakAtSeparators value={option.label ?? option.value} />;
}

function renderWrappedOption(option: SelectorOptionData) {
  return <SelectorOption label={renderWrappedValue(option)} />;
}

/** Whether the member can upload a file into Evidence documents in place, from any picker. */
export function canUploadDocuments(access: WorkspaceAccess): boolean {
  return access.workspaceId !== "demo" && reachesSection(access, "evidenceDocuments");
}

const anyDocument = () => true;

/** Whether the version's file is still stored: one that retention or an erasure deleted can no longer be attached. */
const isStored = (version: DocumentVersion) => !version.tombstonedAt;

/** How a version reads wherever one is chosen: its number, upload date and the API token that sent it. */
export function documentVersionLabel(item: DocumentVersion): string {
  return translate("version1Uploaded23", { value: item.version, second: formatDate(item.uploadedAt), third: item.uploadedThrough ? translate("throughToken", { token: item.uploadedThrough }) : "" });
}

/**
 * The Version field for choosing one exact version of a document: it says when no document is
 * chosen yet and while the versions load, and offers older pages when there are more.
 */
export function DocumentVersionField({
  versions,
  value,
  onChange,
  hasDocument = true,
  isLoading = false,
  isDisabled = false,
  status,
  onLoadOlder,
}: {
  versions: readonly DocumentVersion[] | undefined;
  value: number | undefined;
  onChange: (version: number) => void;
  hasDocument?: boolean;
  isLoading?: boolean;
  isDisabled?: boolean;
  status?: MissingStatus;
  onLoadOlder?: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const placeholder = !hasDocument
    ? t("chooseADocumentFirst")
    : isLoading && !versions
      ? t("loadingVersions")
      : versions && versions.length === 0
        ? t("noVersionsAvailable")
        : t("chooseAVersion");
  return (
    <>
      <Selector
        label={t("version")}
        placeholder={placeholder}
        value={value === undefined ? "" : String(value)}
        onChange={(next) => { if (next) onChange(Number(next)); }}
        options={(versions ?? []).map((item) => ({ value: String(item.version), label: documentVersionLabel(item) }))}
        renderOption={renderWrappedOption}
        renderValue={renderWrappedValue}
        status={status}
        isDisabled={isDisabled || !versions || versions.length === 0}
      />
      {onLoadOlder && (
        <Actions>
          <Button label={t("loadOlderVersions")} variant="secondary" isDisabled={isDisabled}
            isLoading={isLoading} onClick={onLoadOlder} />
        </Actions>
      )}
    </>
  );
}

/**
 * Manages paged document search, version loading, and inline file upload for choosing or
 * uploading one document version inside an open drawer. Resets when closed and aborts stale reads
 * when superseded. A file it uploaded is kept until the drawer closes, so a retry of whatever the
 * caller does with the version never uploads the same file twice.
 */
export function useDocumentVersionPicker(
  isOpen: boolean,
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  {
    initialMode = "existing",
    choosesOwner = false,
    choosesVersion = true,
    documentDetail,
    isOffered = anyDocument,
  }: {
    initialMode?: DocumentPickerMode;
    /** Ask who owns an uploaded document; otherwise the member who uploads it owns it. */
    choosesOwner?: boolean;
    /** Ask for the exact version; otherwise a chosen document stands for its current version. */
    choosesVersion?: boolean;
    /** What stands under a document's title in the list, and under the field once it is chosen. */
    documentDetail?: (document: EvidenceDocument) => string;
    /** Which documents can be chosen at all. */
    isOffered?: (document: EvidenceDocument) => boolean;
  } = {},
) {
  const { t } = useTranslation("controls-frameworks");
  const canUpload = canUploadDocuments(access);
  const resolvedInitialMode: DocumentPickerMode = canUpload ? initialMode : "existing";
  const [mode, setMode] = useState<DocumentPickerMode>(resolvedInitialMode);
  // The person picked the source themselves, so the first read no longer moves it.
  const choseMode = useRef(false);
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
  const titleForFile = useFileTitle();
  const [classification, setClassification] = useState<Classification>("internal");
  const [ownerMemberId, setOwnerMemberId] = useState(access.memberId);
  const [uploadSubmitted, setUploadSubmitted] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [stored, setStored] = useState<{ key: string; choice: DocumentVersionChoice } | null>(null);

  const documentsRead = useRef<AbortController | null>(null);
  const searchRead = useRef<AbortController | null>(null);
  const versionsRead = useRef<AbortController | null>(null);
  const uploadController = useRef<AbortController | null>(null);
  const returnedDocs = useRef<Map<string, EvidenceDocument>>(new Map());
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;

  const uploadKey = JSON.stringify([
    file && [file.name, file.size, file.type, file.lastModified],
    title.trim(),
    classification,
    ownerMemberId,
  ]);
  const { getRequestId, rotateRequestId } = useStableRequestId(uploadKey);
  const uploadedChoice = stored?.key === uploadKey ? stored.choice : null;

  function readDocuments(term: string, before: string | null, isFirst = false) {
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
        const offered = page.documents.filter((item) => isOffered(item) && (choosesVersion || isStored(item.currentVersion)));
        for (const item of offered) {
          returnedDocs.current.set(item.id, item);
        }
        setDocuments((current) => before && current
          ? [...current, ...offered.filter((item) => !current.some(({ id }) => id === item.id))]
          : offered);
        setOlderDocuments(page.nextBefore);
        // With no document to choose, the drawer opens on the way that works.
        if (isFirst && !choseMode.current && canUpload && page.limits && page.documents.length === 0) setMode("upload");
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          onAccessChangeRef.current(failure);
          return;
        }
        setLoadError({ kind: "documents", message: t("couldNotLoadDocuments"), before });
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
        const stored = detail.versions.filter(isStored);
        setVersions((current) => before && current
          ? [...current, ...stored.filter((item) => !current.some((existing) => existing.version === item.version))]
          : stored);
        setOlderVersions(detail.nextBefore);
        if (!before) setVersion(stored[0]?.version);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          onAccessChangeRef.current(failure);
          return;
        }
        setLoadError({ kind: "versions", message: t("couldNotLoadTheDocumentSVersions"), documentId: id, before });
      },
    ).finally(() => {
      if (!controller.signal.aborted) setLoadingVersions(false);
    });
  }

  useEffect(() => {
    choseMode.current = false;
    if (isOpen) {
      setMode(resolvedInitialMode);
      return;
    }
    documentsRead.current?.abort();
    searchRead.current?.abort();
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
    returnedDocs.current.clear();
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
    setStored(null);
  }, [isOpen, resolvedInitialMode, access.memberId]);

  useEffect(() => {
    if (!isOpen) return;
    setDocuments(undefined);
    setOlderDocuments(null);
    const controller = readDocuments("", null, true);
    return () => controller.abort();
  }, [isOpen]);

  useEffect(() => () => {
    documentsRead.current?.abort();
    searchRead.current?.abort();
    versionsRead.current?.abort();
    uploadController.current?.abort();
  }, []);

  function chooseDocument(id: string) {
    const next = documents?.find((item) => item.id === id)
      ?? returnedDocs.current.get(id)
      ?? (chosen?.id === id ? chosen : undefined);
    if (!next) return;
    setChosen(next);
    setVersion(choosesVersion ? undefined : next.currentVersion.version);
    setVersions(undefined);
    setOlderVersions(null);
    if (choosesVersion) readVersions(id, null);
  }

  function clearDocument() {
    versionsRead.current?.abort();
    setChosen(undefined);
    setVersion(undefined);
    setVersions(undefined);
    setOlderVersions(null);
  }

  async function searchDocuments(term: string): Promise<EvidenceDocument[]> {
    const trimmed = term.trim();
    setSearch(trimmed);
    searchRead.current?.abort();
    const controller = new AbortController();
    searchRead.current = controller;
    setLoadingDocuments(true);
    setLoadError(null);
    try {
      const page = await listDocuments({ search: trimmed, classification: null }, null, controller.signal);
      if (controller.signal.aborted) return [];
      setLimits(page.limits ?? null);
      setStorageSetUp(page.limits !== null);
      const offered = page.documents.filter((item) => isOffered(item) && (choosesVersion || isStored(item.currentVersion)));
      for (const item of offered) {
        returnedDocs.current.set(item.id, item);
      }
      setDocuments(offered);
      setOlderDocuments(page.nextBefore);
      return offered;
    } catch (failure: unknown) {
      if (controller.signal.aborted) return [];
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChangeRef.current(failure);
        return [];
      }
      setLoadError({ kind: "documents", message: t("couldNotLoadDocuments"), before: null });
      return [];
    } finally {
      if (!controller.signal.aborted) setLoadingDocuments(false);
    }
  }

  function retry() {
    if (!loadError) return;
    if (loadError.kind === "documents") readDocuments(search, loadError.before, documents === undefined && !search);
    else readVersions(loadError.documentId, loadError.before);
  }

  function selectFile(next: File | File[] | null) {
    const picked = Array.isArray(next) ? next[0] ?? null : next;
    setTitle(titleForFile(title, picked));
    setFile(picked);
    setUploadError(null);
  }

  const documentOptions = [
    ...(chosen && !documents?.some(({ id }) => id === chosen.id) ? [chosen] : []),
    ...(documents ?? []),
  ].map((document) => ({ value: document.id, label: document.title }));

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

  const waitingForVersions = Boolean(chosen) && loadingVersions && version === undefined;

  // What no choice in the fields can fix. Anything else that is missing shows under its field once the member submits.
  const existingBlock = !chosen
    ? documents !== undefined && documents.length === 0 && !search.trim() && !loadError
      ? t("noDocumentsAreAvailableToChoose")
      : undefined
    : waitingForVersions
      ? t("loadingDocumentVersions")
      : version === undefined && versions !== undefined && versions.length === 0 && !olderVersions
        ? t("theFileOfThisDocumentWasDeleted")
        : undefined;
  const { showMissing, missingStatus } = useMissingInput(
    mode === "upload" || existingBlock ? null
      : !chosen ? ["document", t("chooseADocument")]
        : version === undefined ? ["version", t("chooseAVersionText")] : null,
    isOpen && mode,
  );

  const fileProblem = file === null
    ? t("chooseAFileToUpload")
    : file.size === 0
      ? t("thisFileIsEmpty")
      : limits !== null && file.size > limits.maxBytes
        ? t("thisFileIs1TheLimitIs2", { value: formatBytes(file.size), second: formatBytes(limits.maxBytes) })
        : limits !== null && !limits.contentTypes.includes(declaredContentType(file))
          ? t("upload1", { value: allowedTypesText(limits) })
          : null;
  const titleProblem = !title.trim()
    ? t("enterADocumentTitle")
    : codePointLength(title.trim()) > TITLE_MAX
      ? t("use1CharactersOrFewer", { value: formatCount(TITLE_MAX) })
      : null;
  const ownerProblem = !ownerMemberId ? t("chooseTheOwner") : null;
  const uploadMissing = fileProblem ?? titleProblem ?? ownerProblem;

  /**
   * Uploads the file once and returns its version. The same file, title, classification and owner
   * return the version already uploaded instead of sending the file again. `blocker` names a
   * problem in the caller's own fields that stops the upload before it starts.
   */
  async function uploadAndSelect(blocker: string | null = null): Promise<DocumentVersionChoice | null> {
    if (storageSetUp !== true) return null;
    setUploadSubmitted(true);
    if (uploadMissing || blocker || !file) return null;
    if (uploadedChoice) return uploadedChoice;
    setUploading(true);
    setUploadError(null);
    uploadController.current?.abort();
    const controller = new AbortController();
    uploadController.current = controller;
    const key = uploadKey;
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
      const choice: DocumentVersionChoice = {
        documentId: result.document.id,
        version: result.version.version,
        title: result.document.title,
        ...(result.version.uploadedThrough ? { uploadedThrough: result.version.uploadedThrough } : {}),
      };
      setStored({ key, choice });
      return choice;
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
      setUploadError((reason && uploadFailureMessages[reason]) ?? t("theDocumentCouldNotBeUploadedTryAgain"));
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
    choosesOwner,
    mode,
    setMode: (next: DocumentPickerMode) => {
      if (!canUpload && next === "upload") return;
      choseMode.current = true;
      setMode(next);
      setUploadError(null);
    },
    limits,
    storageSetUp,
    uploadUnavailable,
    search,
    setSearch,
    searchDocuments,
    cancelSearch: () => searchRead.current?.abort(),
    documents,
    documentId: chosen?.id,
    chosenDocument: chosen,
    documentDetail: (id: string) => {
      const document = returnedDocs.current.get(id);
      return document && documentDetail?.(document);
    },
    documentOptions,
    olderDocuments,
    loadingDocuments,
    loadMoreDocuments: () => { if (olderDocuments) readDocuments(search, olderDocuments); },
    chooseDocument,
    clearDocument,
    versions,
    version,
    setVersion,
    olderVersions,
    loadingVersions,
    waitingForVersions,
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
    uploadedChoice,
    uploadAndSelect,
    onAccessChange,
    isDirty: isExistingDirty || isUploadDirty,
    isSubmitDisabled: mode === "upload" ? storageSetUp !== true : existingBlock !== undefined,
    disabledReason: mode === "upload" ? undefined : existingBlock,
    /** For the drawer's `onMissing`: set while the member still has to choose the document or its version. */
    showMissing,
    missingStatus,
    selectedChoice,
  };
}

export type DocumentVersionPickerState = ReturnType<typeof useDocumentVersionPicker>;

/**
 * The document field on its own, searched on the server with older documents a press away. A form that takes a
 * document as one optional field uses it with `choosesVersion: false` and its own `label`; `containerRef` is what
 * takes focus when a failed read is tried again.
 */
export function DocumentSearchField({ picker, containerRef, label, isOptional = false, isDisabled = false }: {
  picker: DocumentVersionPickerState;
  containerRef: RefObject<HTMLDivElement | null>;
  label: string;
  isOptional?: boolean;
  isDisabled?: boolean;
}) {
  const { t } = useTranslation("controls-frameworks");
  const documentPlaceholder = !picker.documents
    ? picker.loadError ? t("searchOrChooseADocument") : t("loadingDocuments")
    : picker.documents.length === 0
      ? picker.search.trim() ? t("noDocumentsMatch") : t("noDocumentsAvailable")
      : t("searchOrChooseADocument");

  const pickerRef = useRef(picker);
  pickerRef.current = picker;
  const searchSource = useMemo<SearchSource<SearchableItem>>(() => ({
    bootstrap: async () => {
      const current = pickerRef.current;
      // After a search the documents on hand are only its matches, so an emptied field reads the first page again.
      if (current.documents && current.search === "") {
        return current.documentOptions.map((option) => ({ id: option.value, label: option.label ?? option.value }));
      }
      const docs = await current.searchDocuments("");
      return docs.map((doc) => ({ id: doc.id, label: doc.title }));
    },
    search: async (text: string) => {
      const docs = await pickerRef.current.searchDocuments(text);
      return docs.map((doc) => ({ id: doc.id, label: doc.title }));
    },
    cancel: () => pickerRef.current.cancelSearch(),
  }), []);

  const selectedDocItem: SearchableItem | null = picker.chosenDocument
    ? { id: picker.chosenDocument.id, label: picker.chosenDocument.title }
    : null;

  return (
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
      <Typeahead<SearchableItem>
        label={label}
        placeholder={documentPlaceholder}
        description={(picker.documentId && picker.documentDetail(picker.documentId))
          || (picker.olderDocuments ? t("typePartOfTheTitleToNarrowThe") : undefined)}
        searchSource={searchSource}
        value={selectedDocItem}
        onChange={(item) => {
          if (item) picker.chooseDocument(item.id);
          else picker.clearDocument();
        }}
        hasEntriesOnFocus
        hasClear
        isOptional={isOptional}
        maxMenuItems={100}
        startIcon="search"
        status={picker.missingStatus("document")}
        emptySearchText={t("noDocumentsMatchText")}
        isDisabled={isDisabled}
        renderItem={(item) => <TypeaheadItem item={item} description={picker.documentDetail(item.id)} />}
      />
      {picker.olderDocuments && (
        <Actions>
          <Button
            label={t("loadMoreDocuments")}
            variant="secondary"
            isDisabled={isDisabled}
            isLoading={picker.loadingDocuments}
            onClick={picker.loadMoreDocuments}
          />
        </Actions>
      )}
    </>
  );
}

/**
 * The fields for choosing a document version or uploading a file in place, inside one open
 * `FormDrawer`, so picking or uploading never stacks a second drawer or detours to Evidence.
 * `children` are the caller's own fields, kept in the same stack below these.
 */
export function DocumentVersionPickerFields({ picker, containerRef, isDisabled = false, attached, children }: {
  picker: DocumentVersionPickerState;
  containerRef: RefObject<HTMLDivElement | null>;
  /** Locks every field, such as while the caller sends the chosen version. */
  isDisabled?: boolean;
  /** A first source beside the picker's own: documents the record already holds, chosen in the caller's `field`. */
  attached?: { isChosen: boolean; onChoose: (isChosen: boolean) => void; field: ReactNode };
  children?: ReactNode;
}) {
  const { t } = useTranslation("controls-frameworks");
  const narrow = useIsNarrow();
  const locked = isDisabled || picker.uploading;
  const uploadLocked = locked || picker.uploadedChoice !== null;

  return (
    <ContentStack containerRef={containerRef} tabIndex={-1}>
      {(picker.canUpload || attached) && (
        <RadioList
          label={t("documentSource")}
          value={attached?.isChosen ? ATTACHED_SOURCE : picker.mode}
          orientation={narrow ? "vertical" : "horizontal"}
          isDisabled={locked}
          onChange={(value) => {
            attached?.onChoose(value === ATTACHED_SOURCE);
            if (value !== ATTACHED_SOURCE) picker.setMode(value as DocumentPickerMode);
          }}
        >
          {attached && <RadioListItem value={ATTACHED_SOURCE} label={t("alreadyOnThisControl")} />}
          <RadioListItem value="existing" label={t("chooseExistingDocument")} />
          {picker.canUpload && <RadioListItem value="upload" label={t("uploadAFile")} />}
        </RadioList>
      )}
      {attached?.isChosen ? attached.field : picker.mode === "upload" ? (
        picker.storageSetUp === false ? (
          <NotSetUp
            capability={t("documentStorage")}
            consequence={t("filesCannotBeUploadedOrDownloadedUntilPrivate")}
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
          <RegionSkeleton label={t("checkingDocumentStorage")} rows={3} />
        ) : (
          <>
            <FileInput
              label={t("file")}
              value={picker.file}
              onChange={picker.selectFile}
              accept={picker.limits ? acceptedFiles(picker.limits) : undefined}
              labelTooltip={picker.limits ? t("uploadLimit", { value: allowedTypesText(picker.limits), second: formatBytes(picker.limits.maxBytes) }) : undefined}
              status={picker.fileProblem ? { type: "error", message: picker.fileProblem } : undefined}
              isDisabled={uploadLocked}
            />
            <TextInput
              label={t("title")}
              value={picker.title}
              onChange={picker.setTitle}
              status={picker.titleProblem ? { type: "error", message: picker.titleProblem } : undefined}
              isDisabled={uploadLocked}
            />
            <Selector
              label={t("classification")}
              value={picker.classification}
              description={classificationHelp(picker.classification)}
              onChange={(value) => { if (value) picker.setClassification(value as Classification); }}
              options={(Object.keys(classificationLabels) as Classification[]).map((value) => ({
                value,
                label: classificationLabels[value],
              }))}
              isDisabled={uploadLocked}
            />
            {picker.choosesOwner && (
              <PersonPicker
                access={picker.access}
                role="operator"
                label={t("owner")}
                value={picker.ownerMemberId}
                onChange={picker.setOwnerMemberId}
                onAuthFailure={picker.onAccessChange}
                isRequired
                status={picker.ownerProblem ? { type: "error", message: picker.ownerProblem } : undefined}
                isDisabled={uploadLocked}
              />
            )}
          </>
        )
      ) : (
        <>
          <DocumentSearchField picker={picker} containerRef={containerRef} label={t("document")} isDisabled={locked} />
          <DocumentVersionField
            versions={picker.versions}
            value={picker.version}
            onChange={picker.setVersion}
            hasDocument={Boolean(picker.documentId)}
            isLoading={picker.loadingVersions}
            isDisabled={locked}
            status={picker.missingStatus("version")}
            onLoadOlder={picker.documentId && picker.olderVersions ? picker.loadOlderVersions : undefined}
          />
        </>
      )}
      {children}
    </ContentStack>
  );
}
