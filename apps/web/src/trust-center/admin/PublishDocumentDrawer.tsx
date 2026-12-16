import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import {
  Typeahead,
  TypeaheadItem,
  type BaseTypeaheadHandle,
  type SearchableItem,
  type SearchSource,
} from "@astryxdesign/core/Typeahead";
import { isCancelledError, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../../api";
import {
  classificationLabels,
  listDocuments,
  type DocumentPage,
  type DocumentVersion,
  type EvidenceDocument,
} from "../../evidence-documents/transport";
import { workspaceHref } from "../../routes/paths";
import { sameMemberScope, sessionScopeKey } from "../../shared/access";
import { isAuthError } from "../../shared/apiError";
import { SEARCH_DEBOUNCE_MS } from "../../shared/limits";
import { fieldStatus, useServerError, type FieldProblem } from "../../ui/feedback";
import { formatDate } from "../../ui/format";
import { PageFailure, TightStack } from "../../ui/layout";
import { ConfirmDialog } from "../../ui/overlay/Dialogs";
import { FormSection } from "../../ui/forms/FormSection";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../../ui/states/PageSkeleton";
import { reachesSection } from "../../workspace-session/capabilities";
import { trustCenterKeys } from "../queries";
import { TrustCenterScopeError } from "../transport";
import {
  TRUST_CENTER_SUMMARY_MAX_CHARS,
  TRUST_CENTER_TITLE_MAX_CHARS,
  type PublishDocumentInput,
  type TrustCenterDocumentAccess,
} from "../types";
import {
  disclosureConfirmDescription,
  loadAllDocumentVersions,
  recheckDocumentNotFoundScope,
  requiresDisclosureConfirm,
} from "./disclosureConfirm";

type Field = "documentId" | "version" | "publicTitle" | "publicSummary";
type DocumentItem = SearchableItem;

type PendingDisclosureConfirm = {
  document: EvidenceDocument;
  version: DocumentVersion;
  input: PublishDocumentInput;
};

/** Show every document returned by a server search page; never silently drop matches. */
const EVERY_RESULT = Number.POSITIVE_INFINITY;

const toDocumentItem = (doc: EvidenceDocument): DocumentItem => ({ id: doc.id, label: doc.title });

function isDocumentScopeFailure(failure: unknown): boolean {
  return failure instanceof TrustCenterScopeError || isAuthError(failure);
}

async function fetchEvidenceDocumentsPage(
  access: WorkspaceAccess,
  search: string,
  signal: AbortSignal,
): Promise<DocumentPage> {
  try {
    const page = await listDocuments({ search, classification: null }, null, signal);
    if (!sameMemberScope(page.access, access)) {
      throw new TrustCenterScopeError();
    }
    return page;
  } catch (failure: unknown) {
    return recheckDocumentNotFoundScope(access, failure, signal);
  }
}

function titleProblem(value: string): FieldProblem<Field> | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if ([...trimmed].length > TRUST_CENTER_TITLE_MAX_CHARS || /\p{Cc}/u.test(trimmed)) {
    return {
      field: "publicTitle",
      message: `Enter a public title of up to ${TRUST_CENTER_TITLE_MAX_CHARS} characters.`,
    };
  }
  return null;
}

function summaryProblem(value: string): FieldProblem<Field> | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if ([...trimmed].length > TRUST_CENTER_SUMMARY_MAX_CHARS) {
    return {
      field: "publicSummary",
      message: `Enter a public summary of up to ${TRUST_CENTER_SUMMARY_MAX_CHARS} characters.`,
    };
  }
  return null;
}

/**
 * DESIGN.md pattern 2: wide form drawer for selecting an existing evidence document (and version)
 * via searchable Typeahead to publish on the public Trust Center.
 */
export default function PublishDocumentDrawer({
  access,
  isOpen,
  busy,
  error,
  onAccessChange,
  onClose,
  onSubmit,
}: {
  access: WorkspaceAccess;
  isOpen: boolean;
  busy: boolean;
  error: string;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
  onSubmit: (input: PublishDocumentInput) => void;
}) {
  const queryClient = useQueryClient();
  const canReadDocuments = reachesSection(access, "evidenceDocuments");
  const scopeKey = JSON.stringify(sessionScopeKey(access));
  const [chosen, setChosen] = useState<EvidenceDocument>();
  const [version, setVersion] = useState<number>();
  const [publicTitle, setPublicTitle] = useState("");
  const [publicSummary, setPublicSummary] = useState("");
  const [accessChoice, setAccessChoice] = useState<TrustCenterDocumentAccess | null>(null);
  const [searchHasMore, setSearchHasMore] = useState<boolean | null>(null);
  const [searchError, setSearchError] = useState(false);
  const [problem, setProblem] = useState<FieldProblem<Field> | null>(null);
  const [pendingConfirm, setPendingConfirm] = useState<PendingDisclosureConfirm | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  const typeaheadInputRef = useRef<HTMLInputElement>(null);
  const typeaheadHandleRef = useRef<BaseTypeaheadHandle>(null);
  const wasBusyRef = useRef(busy);
  const returnedDocsRef = useRef(new Map<string, EvidenceDocument>());
  const activeSearchKeyRef = useRef<readonly unknown[] | null>(null);
  const searchSeqRef = useRef(0);
  const latestAccessRef = useRef(access);
  latestAccessRef.current = access;
  const latestOnAccessChangeRef = useRef(onAccessChange);
  latestOnAccessChangeRef.current = onAccessChange;

  const serverError = useServerError(error, problem);

  useEffect(() => {
    const cancelPendingSearch = () => {
      searchSeqRef.current += 1;
      const key = activeSearchKeyRef.current;
      if (key) {
        activeSearchKeyRef.current = null;
        void queryClient.cancelQueries({ queryKey: key, exact: true });
      }
    };
    if (!isOpen) {
      cancelPendingSearch();
      setPendingConfirm(null);
      setSearchError(false);
      setSearchHasMore(null);
      return undefined;
    }
    setChosen(undefined);
    setVersion(undefined);
    setPublicTitle("");
    setPublicSummary("");
    setAccessChoice(null);
    setSearchHasMore(null);
    setSearchError(false);
    setProblem(null);
    setPendingConfirm(null);
    return cancelPendingSearch;
  }, [isOpen, queryClient]);

  useEffect(() => {
    returnedDocsRef.current.clear();
    setChosen(undefined);
    setVersion(undefined);
    setSearchHasMore(null);
    setSearchError(false);
    return () => {
      searchSeqRef.current += 1;
      const key = activeSearchKeyRef.current;
      if (key) {
        activeSearchKeyRef.current = null;
        void queryClient.cancelQueries({ queryKey: key, exact: true });
      }
    };
  }, [queryClient, scopeKey]);

  useEffect(() => {
    const wasBusy = wasBusyRef.current;
    wasBusyRef.current = busy;
    if ((wasBusy && !busy) || error) {
      setPendingConfirm(null);
    }
  }, [busy, error]);

  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);

  const initialDocumentsQuery = useQuery({
    queryKey: trustCenterKeys.evidenceDocuments(access, ""),
    queryFn: ({ signal }) => fetchEvidenceDocumentsPage(access, "", signal),
    enabled: isOpen && canReadDocuments,
  });

  const initialDocuments = initialDocumentsQuery.data?.documents ?? [];
  const initialHasMore = initialDocumentsQuery.data?.nextBefore !== null && initialDocumentsQuery.data !== undefined;
  const hasMoreDocuments = searchHasMore ?? initialHasMore;

  const initialDocumentsRef = useRef<EvidenceDocument[]>(initialDocuments);
  initialDocumentsRef.current = initialDocuments;

  useEffect(() => {
    for (const doc of initialDocuments) {
      returnedDocsRef.current.set(doc.id, doc);
    }
  }, [initialDocuments]);

  const searchSource = useMemo<SearchSource<DocumentItem>>(() => {
    const cancelActive = () => {
      searchSeqRef.current += 1;
      const key = activeSearchKeyRef.current;
      if (key) {
        activeSearchKeyRef.current = null;
        void queryClient.cancelQueries({ queryKey: key, exact: true });
      }
    };
    return {
      bootstrap: () => initialDocumentsRef.current.map(toDocumentItem),
      search: async (text: string) => {
        const trimmed = text.trim();
        cancelActive();
        if (!trimmed) {
          setSearchError(false);
          setSearchHasMore(null);
          return initialDocumentsRef.current.map(toDocumentItem);
        }
        const seq = searchSeqRef.current;
        const currentAccess = latestAccessRef.current;
        const queryKey = trustCenterKeys.evidenceDocuments(currentAccess, trimmed);
        activeSearchKeyRef.current = queryKey;
        try {
          const page = await queryClient.fetchQuery({
            queryKey,
            queryFn: ({ signal }) => fetchEvidenceDocumentsPage(currentAccess, trimmed, signal),
            staleTime: 0,
          });
          if (activeSearchKeyRef.current === queryKey) activeSearchKeyRef.current = null;
          if (seq !== searchSeqRef.current) return [];
          setSearchError(false);
          for (const doc of page.documents) {
            returnedDocsRef.current.set(doc.id, doc);
          }
          setSearchHasMore(page.nextBefore !== null);
          return page.documents.map(toDocumentItem);
        } catch (failure: unknown) {
          if (activeSearchKeyRef.current === queryKey) activeSearchKeyRef.current = null;
          if (isCancelledError(failure) || seq !== searchSeqRef.current) return [];
          if (isDocumentScopeFailure(failure)) {
            setSearchError(false);
            typeaheadHandleRef.current?.close();
            // 401 and 403 already trigger useQuerySessionScope -> onAccessChange(error) via QueryCache;
            // route scope mismatches (TrustCenterScopeError) through onAccessChange here.
            if (!isAuthError(failure)) {
              latestOnAccessChangeRef.current();
            }
            return [];
          }
          setSearchError(true);
          typeaheadHandleRef.current?.close();
          throw failure;
        }
      },
      cancel: cancelActive,
    };
  }, [queryClient, scopeKey]);

  const chosenId = chosen?.id ?? "";

  const versionsQuery = useQuery({
    queryKey: trustCenterKeys.evidenceDocumentVersions(access, chosenId),
    queryFn: ({ signal }) => loadAllDocumentVersions(access, chosenId, signal),
    enabled: isOpen && canReadDocuments && chosenId !== "",
  });

  useEffect(() => {
    if (initialDocumentsQuery.error instanceof TrustCenterScopeError) {
      latestOnAccessChangeRef.current();
    }
  }, [initialDocumentsQuery.error]);

  useEffect(() => {
    if (versionsQuery.error instanceof TrustCenterScopeError) {
      latestOnAccessChangeRef.current();
    }
  }, [versionsQuery.error]);

  const versions = (versionsQuery.data?.versions ?? []).filter((item) => !item.tombstonedAt);
  const latestVersion = versions[0]?.version;

  useEffect(() => {
    if (chosenId && version === undefined && latestVersion !== undefined) {
      setVersion(latestVersion);
    }
  }, [chosenId, version, latestVersion]);

  function selectDocument(next: EvidenceDocument | undefined) {
    setChosen(next);
    setVersion(undefined);
    setPendingConfirm(null);
    if (problem?.field === "documentId" || problem?.field === "version") setProblem(null);
  }

  const initialScopeFailed = initialDocumentsQuery.isError
    && isDocumentScopeFailure(initialDocumentsQuery.error);
  const initialLoadFailed = initialDocumentsQuery.isError && !initialScopeFailed;

  const noDocumentsInWorkspace = canReadDocuments
    && initialDocumentsQuery.data !== undefined
    && initialDocuments.length === 0
    && !chosen;

  const versionsScopeFailed = Boolean(chosen)
    && versionsQuery.isError
    && isDocumentScopeFailure(versionsQuery.error);
  const versionsPending = Boolean(chosen)
    && (versionsQuery.isPending || versionsScopeFailed || (versionsQuery.isFetching && versions.length === 0));
  const versionsFailed = Boolean(chosen)
    && versionsQuery.isError
    && !versionsScopeFailed;
  const versionsMissing = Boolean(chosen)
    && versionsQuery.isSuccess
    && !versionsPending
    && versions.length === 0;
  const selectedVersionRecord = version !== undefined
    ? versions.find((item) => item.version === version)
    : undefined;
  const versionUnready = Boolean(chosen) && (versionsPending || versionsFailed || !selectedVersionRecord);

  const disabledReason = !canReadDocuments
    ? "Your workspace capabilities do not include reading Evidence documents."
    : initialDocumentsQuery.isPending || initialScopeFailed
      ? "Wait for Evidence documents to load."
      : initialLoadFailed
        ? "Retry loading Evidence documents to choose one."
        : noDocumentsInWorkspace
          ? "Upload an evidence document before publishing to the Trust Center."
          : !chosen
            ? searchError
              ? "Retry searching Evidence documents to choose one."
              : "Choose an evidence document before publishing."
            : versionsPending
              ? "Wait for document versions to load."
              : versionsFailed
                ? "Retry loading document versions before publishing."
                : versionsMissing
                  ? "This document has no uploaded versions to publish."
                  : !selectedVersionRecord
                    ? "Choose a version before publishing."
                    : undefined;

  const effectiveAccess: TrustCenterDocumentAccess = accessChoice
    ?? (chosen && (chosen.classification === "confidential" || chosen.classification === "restricted") ? "on_request" : "public");

  function submit() {
    if (busy || disabledReason || versionUnready) return;
    const next = (!chosen ? { field: "documentId" as const, message: "Choose an evidence document." } : null)
      ?? (chosen && !selectedVersionRecord
        ? { field: "version" as const, message: "Choose a version." }
        : null)
      ?? titleProblem(publicTitle)
      ?? summaryProblem(publicSummary);
    setProblem(next);
    if (next || !chosen || !selectedVersionRecord) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    const trimmedTitle = publicTitle.trim();
    const trimmedSummary = publicSummary.trim();
    const publishInput: PublishDocumentInput = {
      documentId: chosen.id,
      version: selectedVersionRecord.version,
      access: effectiveAccess,
      ...(trimmedTitle ? { publicTitle: trimmedTitle } : {}),
      ...(trimmedSummary ? { publicSummary: trimmedSummary } : {}),
    };
    if (requiresDisclosureConfirm(chosen.classification)) {
      setPendingConfirm({
        document: chosen,
        version: selectedVersionRecord,
        input: publishInput,
      });
      return;
    }
    serverError.submitted();
    onSubmit(publishInput);
  }

  const isDirty = chosen !== undefined || publicTitle !== "" || publicSummary !== "" || accessChoice !== null;

  return (
    <>
      <FormDrawer
        isOpen={isOpen}
        size="wide"
        title="Publish document"
        submitLabel="Publish document"
        isSubmitting={busy}
        isDirty={isDirty}
        disabledReason={disabledReason}
        error={serverError.shown || undefined}
        onFormChange={serverError.edited}
        formRef={form}
        onClose={onClose}
        onSubmit={submit}
      >
        {!canReadDocuments ? (
          <PageFailure
            kind="denied"
            headingLevel={3}
            announcement="status"
            title="Evidence documents cannot be listed"
            description="Reading Evidence documents requires contribution access. Ask a workspace administrator to update your presets."
          />
        ) : (
          <>
            <FormSection title="Document"
              description="The chosen evidence document becomes downloadable on the public Trust Center.">
            {initialDocumentsQuery.isPending || initialScopeFailed ? (
              <RegionSkeleton label="Loading evidence documents" rows={2} />
            ) : initialLoadFailed ? (
              <PageFailure
                kind="load"
                headingLevel={3}
                title="Could not load Evidence documents"
                onRetry={() => void initialDocumentsQuery.refetch()}
              />
            ) : noDocumentsInWorkspace ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title="No evidence documents yet"
                description="Upload a document in Evidence, then publish it to the Trust Center."
                actions={(
                  <Link href={workspaceHref("evidence", { section: "documents" })}>
                    Open Evidence documents
                  </Link>
                )}
              />
            ) : (
              <>
                <TightStack>
                  <Typeahead<DocumentItem>
                    ref={typeaheadInputRef}
                    handleRef={typeaheadHandleRef}
                    label="Evidence document"
                    placeholder="Search evidence documents"
                    description={hasMoreDocuments && !searchError ? "Type more of the title to narrow the list." : undefined}
                    searchSource={searchSource}
                    value={chosen ? toDocumentItem(chosen) : null}
                    onChange={(item) => {
                      const next = item ? returnedDocsRef.current.get(item.id) : undefined;
                      selectDocument(next);
                    }}
                    hasEntriesOnFocus
                    hasClear
                    maxMenuItems={EVERY_RESULT}
                    debounceMs={SEARCH_DEBOUNCE_MS}
                    startIcon="search"
                    status={fieldStatus(problem, "documentId")}
                    emptySearchText={searchError ? "Could not search Evidence documents." : "No evidence documents match."}
                    isDisabled={busy}
                    renderItem={(item) => {
                      const doc = returnedDocsRef.current.get(item.id);
                      const detail = doc
                        ? `${classificationLabels[doc.classification]} · ${doc.currentVersion.fileName}`
                        : undefined;
                      return <TypeaheadItem item={item} description={detail} />;
                    }}
                  />
                  {searchError && (
                    <PageFailure
                      kind="load"
                      headingLevel={3}
                      title="Could not search Evidence documents"
                      onRetry={() => {
                        setSearchError(false);
                        typeaheadInputRef.current?.focus();
                        typeaheadHandleRef.current?.open();
                      }}
                    />
                  )}
                </TightStack>
                {chosen && (
                  versionsFailed ? (
                    <PageFailure
                      kind="load"
                      headingLevel={3}
                      title="Could not load document versions"
                      onRetry={() => void versionsQuery.refetch()}
                    />
                  ) : (
                    <Selector
                      label="Version"
                      placeholder={versionsQuery.isPending ? "Loading versions" : "Choose a version"}
                      value={version === undefined ? "" : String(version)}
                      onChange={(value) => {
                        if (value) {
                          setVersion(Number(value));
                          if (problem?.field === "version") setProblem(null);
                        }
                      }}
                      options={versions.map((item) => ({
                        value: String(item.version),
                        label: `Version ${item.version}, uploaded ${formatDate(item.uploadedAt)} (${item.fileName})`,
                      }))}
                      status={fieldStatus(problem, "version")}
                      isDisabled={busy || versions.length === 0}
                    />
                  )
                )}
              </>
            )}
            </FormSection>
            <FormSection title="Public listing">
            <TextInput
              label="Public title"
              description="Shown instead of the evidence document title."
              placeholder={chosen?.title}
              value={publicTitle}
              onChange={(value) => {
                setPublicTitle(value);
                if (problem?.field === "publicTitle") setProblem(null);
              }}
              onBlur={() => {
                if (publicTitle.trim()) setProblem((current) => current ?? titleProblem(publicTitle));
              }}
              status={fieldStatus(problem, "publicTitle")}
              isOptional
              isDisabled={busy}
            />
            <RadioList
              label="Who can download it"
              value={effectiveAccess}
              isDisabled={busy}
              onChange={(value) => setAccessChoice(value as TrustCenterDocumentAccess)}
            >
              <RadioListItem value="public" label="Anyone" description="Visitors download it straight from the page." />
              <RadioListItem
                value="on_request"
                label="On request"
                description="Visitors see it listed and ask for it. You approve each request; a private link opens it for a limited time."
              />
            </RadioList>
            <TextArea
              label="Public summary"
              value={publicSummary}
              onChange={(value) => {
                setPublicSummary(value);
                if (problem?.field === "publicSummary") setProblem(null);
              }}
              onBlur={() => {
                if (publicSummary.trim()) setProblem((current) => current ?? summaryProblem(publicSummary));
              }}
              status={fieldStatus(problem, "publicSummary")}
              rows={3}
              maxLength={TRUST_CENTER_SUMMARY_MAX_CHARS}
              isOptional
              isDisabled={busy}
            />
            </FormSection>
          </>
        )}
      </FormDrawer>
      <OverlayPresence value={pendingConfirm}>
        {(pending) => {
          const classificationLabel = classificationLabels[pending.document.classification];
          return (
            <ConfirmDialog
              isOpen
              onClose={() => {
                if (!busy) setPendingConfirm(null);
              }}
              title={`Publish ${classificationLabel} document publicly?`}
              description={disclosureConfirmDescription({
                documentTitle: pending.document.title,
                classification: pending.document.classification,
                version: pending.version.version,
                fileName: pending.version.fileName,
                publicTitle: pending.input.publicTitle,
              })}
              actionLabel="Publish publicly"
              actionVariant="primary"
              isBusy={busy}
              onConfirm={() => {
                serverError.submitted();
                onSubmit({ ...pending.input, confirmNonPublicDisclosure: true });
              }}
            />
          );
        }}
      </OverlayPresence>
    </>
  );
}
