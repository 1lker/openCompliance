import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState, type RefObject } from "react";
import { ApiError } from "../api";
import { listDocuments, loadDocument, type DocumentVersion, type EvidenceDocument } from "../evidence-documents/transport";
import { formatDate } from "../ui/format";

/** One exact document version chosen for a vendor review. */
export interface DocumentVersionChoice {
  documentId: string;
  version: number;
  title: string;
  uploadedThrough?: string;
}

/** Which document slot of a vendor review is currently choosing a version. */
export type ReviewDocumentKind = "report" | "questionnaire" | "certificate";

export const reviewDocumentPickerTitles: Record<ReviewDocumentKind, string> = {
  report: "Choose report",
  questionnaire: "Choose questionnaire",
  certificate: "Choose certificate document",
};

export const reviewDocumentPickerSubtitle = "The review points at this exact version and never copies it.";

type PickerLoadError =
  | { kind: "documents"; message: string; before: string | null }
  | { kind: "versions"; message: string; documentId: string; before: string | null };

/**
 * Manages paged document search and version loading for picking one document version inside the open
 * vendor review drawer. Resets cleanly when closed and aborts stale reads when superseded.
 */
export function useVendorDocumentPicker(isOpen: boolean, onAccessChange: (error?: ApiError) => void) {
  const [search, setSearch] = useState("");
  const [documents, setDocuments] = useState<EvidenceDocument[]>();
  const [olderDocuments, setOlderDocuments] = useState<string | null>(null);
  const [loadingDocuments, setLoadingDocuments] = useState(false);
  const [chosen, setChosen] = useState<EvidenceDocument>();
  const [versions, setVersions] = useState<DocumentVersion[]>();
  const [olderVersions, setOlderVersions] = useState<string | null>(null);
  const [loadingVersions, setLoadingVersions] = useState(false);
  const [version, setVersion] = useState<number>();
  const [loadError, setLoadError] = useState<PickerLoadError | null>(null);
  const documentsRead = useRef<AbortController | null>(null);
  const versionsRead = useRef<AbortController | null>(null);
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;

  function readDocuments(term: string, before: string | null) {
    documentsRead.current?.abort();
    const controller = new AbortController();
    documentsRead.current = controller;
    setLoadingDocuments(true);
    setLoadError(null);
    listDocuments({ search: term, classification: null }, before, controller.signal).then(
      (page) => {
        if (controller.signal.aborted) return;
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
    if (isOpen) return;
    documentsRead.current?.abort();
    versionsRead.current?.abort();
    setSearch("");
    setDocuments(undefined);
    setOlderDocuments(null);
    setLoadingDocuments(false);
    setChosen(undefined);
    setVersions(undefined);
    setOlderVersions(null);
    setLoadingVersions(false);
    setVersion(undefined);
    setLoadError(null);
  }, [isOpen]);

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

  const disabledReason = !chosen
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

  return {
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
    isDirty: search !== "" || chosen !== undefined,
    disabledReason,
    selectedChoice,
  };
}

export type VendorDocumentPickerState = ReturnType<typeof useVendorDocumentPicker>;

/**
 * In-drawer document version selector for a vendor review. Renders inside the single open
 * `FormDrawer` so picking a document never stacks a second modal drawer on top of the review form.
 */
export function VendorDocumentPickerFields({ picker, containerRef }: {
  picker: VendorDocumentPickerState;
  containerRef: RefObject<HTMLDivElement | null>;
}) {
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
    <VStack ref={containerRef} tabIndex={-1} gap={4}>
      {picker.loadError && (
        <Banner
          status="error"
          role="alert"
          title={picker.loadError.message}
          endContent={(
            <Button
              label="Retry"
              variant="secondary"
              isLoading={picker.loadingDocuments || picker.loadingVersions}
              onClick={() => {
                containerRef.current?.focus();
                picker.retry();
              }}
            />
          )}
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
        <HStack>
          <Button
            label="Load more documents"
            variant="secondary"
            isLoading={picker.loadingDocuments}
            onClick={picker.loadMoreDocuments}
          />
        </HStack>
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
        <HStack>
          <Button
            label="Load older versions"
            variant="secondary"
            isLoading={picker.loadingVersions}
            onClick={picker.loadOlderVersions}
          />
        </HStack>
      )}
    </VStack>
  );
}
